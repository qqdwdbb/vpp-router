package main

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// An exit is an interface whose outgoing traffic NAT44 translates to the interface's own
// address, as the installer sets up its WAN. The panel turns it on and off for any interface,
// so that a second uplink needs no hand-written NAT. VPP runs NAT44-EI or NAT44-ED, whichever
// plugin its startup file enables; the commands follow that.

// natModeOf is the NAT44 plugin the file's NAT lines are written for and the one VPP runs.
// The file's lines win when VPP has no NAT plugin; it is an error when the two differ, or
// when neither says.
func natModeOf(file *cliFile, name string, live *liveState) (natMode, error) {
	var mode natMode
	for _, line := range file.lines {
		switch line.kind {
		case lineNATEnable, lineNATAddress, lineNATOutput, lineNATHairpin, lineNATPool, lineNATContext, lineNATReceive:
			if mode != "" && line.nat != mode {
				return "", fmt.Errorf("%s 里同时有 NAT44-EI 和 NAT44-ED 的命令", name)
			}
			mode = line.nat
		}
	}
	switch {
	case mode == "" && live.NAT == "":
		return "", errors.New("VPP 没有加载 NAT 插件（nat44_ei_plugin.so 或 nat_plugin.so）")
	case mode == "":
		return live.NAT, nil
	case live.NAT != "" && live.NAT != mode:
		return "", fmt.Errorf("%s 里是 %s 的命令，VPP 运行的却是 %s，先在系统页把 NAT 模式改一致", name, mode, live.NAT)
	}
	return mode, nil
}

// natLines returns the file's NAT lines for iface: the pool from its address, and the output
// feature.
func natLines(file *cliFile, iface string) (pool, output []int) {
	return file.own(iface, lineNATAddress), file.own(iface, lineNATOutput)
}

// natEnabled is whether iface is an exit: translated by the output feature to its own address,
// taken from the interface ("add interface address") or, for an exit with a pool of its own,
// written as that address.
func natEnabled(file *cliFile, iface string) bool {
	pool, output := natLines(file, iface)
	return len(output) > 0 && (len(pool) > 0 || exitPool(file, iface) != nil)
}

// NAT44-EI chooses the outside address by the inside one, not by where the packet leaves:
// among the pool addresses not bound to a table it starts at (inside address mod pool size)
// and takes the last free one it passes. With two exits each giving the pool its address, the
// hosts whose inside address picks the other exit's leave with a source that exit's upstream
// never routes back. So under EI only one exit takes its address from the interface; every
// other exit gets a pool of its own, as a NAT context (plugins/nat-ei-context, README
// "NAT44 EI per-egress isolation"):
//
//	ip table add N
//	create loopback interface instance N
//	set interface ip table loopN N
//	set interface state loopN up
//	ip route add 0.0.0.0/0 table N via ip4-lookup-in-table 0
//	nat44 ei add address A tenant-vrf N
//	set interface nat44 ei out IF output-feature
//	nat44 ei context IF loopN
//	nat44 ei pool receive A IF
//
// What leaves by IF counts as coming from loopN's table N, whose only address is A, IF's own
// static address; reverse-NAT replies are routed in table 0 again. pool receive keeps A's
// receive route on IF. A context exit needs a static address: EI has no form taking a table's
// address from an interface, so two exits on DHCP or PPPoE are refused under EI (ED chooses
// by exit, VPP patch 0034). The system page's NAT mode switch turns these lines into ED's and
// back (vpp-system README, multi-exit).

// ownPool is an exit's pool of its own: the address, and under EI its context.
type ownPool struct {
	addr  netip.Addr
	vrf   uint32 // 0 under ED
	loop  string // the context loopback, EI
	lines []int  // the pool, context and receive lines; with block, the loopback and its table's
	block bool   // the loopback and table lines are this exit's alone
}

// ownPoolAddressError refuses to take away the address an exit's own pool is.
func ownPoolAddressError(name string, pool *ownPool) error {
	return fmt.Errorf("%s 是出口，NAT 地址池写的是它的地址 %s（NAT44-EI 多出口），先取消出口再改这个地址", name, pool.addr)
}

// staticIPv4 is the interface's first static IPv4 address in the file, or invalid.
func staticIPv4(file *cliFile, iface string) netip.Addr {
	for _, i := range file.own(iface, lineAddress) {
		if p := file.lines[i].prefix; p.Addr().Is4() {
			return p.Addr()
		}
	}
	return netip.Addr{}
}

// exitPool finds iface's own pool: a pool line with one of its static addresses, and under EI
// its context line and that loopback's table. nil when iface has none.
func exitPool(file *cliFile, iface string) *ownPool {
	mine := map[netip.Addr]bool{}
	for _, i := range file.own(iface, lineAddress) {
		mine[file.lines[i].prefix.Addr()] = true
	}
	var pool *ownPool
	for i, line := range file.lines {
		if line.kind == lineNATPool && mine[line.pool] {
			pool = &ownPool{addr: line.pool, vrf: line.vrf, lines: []int{i}}
			break
		}
	}
	if pool == nil {
		return nil
	}
	if pool.vrf != 0 {
		contexts := file.own(iface, lineNATContext)
		if len(contexts) != 1 {
			return nil
		}
		pool.loop = file.lines[contexts[0]].ctx
		pool.lines = append(pool.lines, contexts[0])
		block := loopBlock(file, pool.loop, pool.vrf)
		// The loopback and its table are the exit's when nothing else names them than the
		// context line and the table binding.
		if block != nil && len(file.references(pool.loop)) == 2 {
			pool.lines, pool.block = append(pool.lines, block...), true
		}
	}
	for _, i := range file.own(iface, lineNATReceive) {
		if file.lines[i].pool == pool.addr {
			pool.lines = append(pool.lines, i)
		}
	}
	slices.Sort(pool.lines)
	return pool
}

func tableLines(table uint32, loop string) []string {
	return []string{
		fmt.Sprintf("ip table add %d", table),
		fmt.Sprintf("create loopback interface instance %d", table),
		fmt.Sprintf("set interface ip table %s %d", loop, table),
		stateCommand(loop, true),
		fmt.Sprintf("ip route add 0.0.0.0/0 table %d via ip4-lookup-in-table 0", table),
	}
}

// loopBlock returns the lines tableLines writes for loop and table, when the file has each once.
func loopBlock(file *cliFile, loop string, table uint32) []int {
	if loop != fmt.Sprintf("loop%d", table) {
		return nil
	}
	var found []int
	for _, text := range tableLines(table, loop) {
		at := -1
		for i, line := range file.lines {
			if strings.Join(strings.Fields(line.text), " ") == text {
				if at >= 0 {
					return nil
				}
				at = i
			}
		}
		if at < 0 {
			return nil
		}
		found = append(found, at)
	}
	// Nothing else may configure the loopback.
	if len(file.own(loop)) != 2 {
		return nil
	}
	return found
}

// freeTable is the first table N from 100 with no loopN and no table N, in the file or VPP.
func freeTable(file *cliFile, live *liveState) uint32 {
	for n := uint32(100); ; n++ {
		loop := fmt.Sprintf("loop%d", n)
		used := live.find(loop) != nil || file.mentions(loop) || live.Tables[n]
		for _, line := range file.lines {
			f := line.words
			if !used && slices.Contains(f, "table") && slices.Contains(f, strconv.FormatUint(uint64(n), 10)) {
				used = true
			}
			if !used && line.kind == lineNATPool && line.vrf == n {
				used = true
			}
		}
		if !used {
			return n
		}
	}
}

// ownPoolSteps are the commands giving name a pool of its own, with undo; output adds the
// output feature, which a converted exit has already.
func ownPoolSteps(name string, addr netip.Addr, table uint32, output bool) (texts []string, steps []step) {
	loop := fmt.Sprintf("loop%d", table)
	texts = tableLines(table, loop)
	steps = []step{
		{texts[0], fmt.Sprintf("ip table del %d", table)},
		{texts[1], "delete loopback interface intfc " + loop},
		{texts[2], ""},
		{texts[3], ""},
		{texts[4], fmt.Sprintf("ip route del 0.0.0.0/0 table %d via ip4-lookup-in-table 0", table)},
	}
	pool := fmt.Sprintf("nat44 ei add address %s tenant-vrf %d", addr, table)
	texts = append(texts, pool)
	steps = append(steps, step{pool, pool + " del"})
	if output {
		texts = append(texts, natOutputCommand(natEI, name, false))
		steps = append(steps, step{natOutputCommand(natEI, name, false), natOutputCommand(natEI, name, true)})
	}
	context := "nat44 ei context " + name + " " + loop
	receive := fmt.Sprintf("nat44 ei pool receive %s %s", addr, name)
	texts = append(texts, context, receive)
	steps = append(steps, step{context, context + " del"}, step{receive, ""})
	return texts, steps
}

// removeOwnPool takes an exit's own pool out of the file and VPP: the context, the pool
// address, the output feature, then the loopback and its table.
func removeOwnPool(file *cliFile, c *change, mode natMode, name string, pool *ownPool) {
	_, output := natLines(file, name)
	for _, i := range pool.lines {
		if file.lines[i].kind == lineNATReceive {
			// It has no undo of its own; put back last, after the address and the output feature.
			c.steps = append(c.steps, step{"", strings.TrimSpace(file.lines[i].text)})
		}
	}
	if mode == natEI && pool.loop != "" {
		context := "nat44 ei context " + name + " " + pool.loop
		c.steps = append(c.steps, step{context + " del", context})
	}
	address := "nat44 " + mode.word() + "add address " + pool.addr.String()
	if pool.vrf != 0 {
		address += fmt.Sprintf(" tenant-vrf %d", pool.vrf)
	}
	c.steps = append(c.steps, step{address + " del", address})
	if len(output) > 0 {
		c.steps = append(c.steps, step{natOutputCommand(mode, name, true), natOutputCommand(mode, name, false)})
	}
	if pool.block {
		c.steps = append(c.steps,
			step{fmt.Sprintf("ip route del 0.0.0.0/0 table %d via ip4-lookup-in-table 0", pool.vrf), fmt.Sprintf("ip route add 0.0.0.0/0 table %d via ip4-lookup-in-table 0", pool.vrf)},
			step{"delete loopback interface intfc " + pool.loop, strings.Join(tableLines(pool.vrf, pool.loop)[1:4], "\n")},
			step{fmt.Sprintf("ip table del %d", pool.vrf), fmt.Sprintf("ip table add %d", pool.vrf)})
	}
	drop := append(slices.Clone(pool.lines), output...)
	// Under ED the system page's switch left the EI lines as comments, to restore when switching
	// back: without the exit they would come back alone.
	for i, line := range file.lines {
		text, ok := strings.CutPrefix(strings.TrimSpace(line.text), "#ei-only:")
		if !ok || mode != natED {
			continue
		}
		if l := parseLine(strings.TrimSpace(text)); (l.kind == lineNATContext || l.kind == lineNATReceive) && l.iface == name || l.kind == lineNATPool && l.pool == pool.addr {
			drop = append(drop, i)
		}
	}
	file.remove(drop...)
}

// eiExitPlan decides, under NAT44-EI, how name becomes an exit beside the others: with a pool
// of its own, or from its interface while the other exits that take theirs from an interface
// move to pools of their own (convert). Refused when that needs a pool for an exit without a
// static address, or the context plugin is not loaded.
func eiExitPlan(file *cliFile, live *liveState, name string) (own bool, convert []string, err error) {
	var shared []string
	for _, i := range file.find(lineNATOutput) {
		other := file.lines[i].iface
		if other != name && natEnabled(file, other) && len(file.own(other, lineNATAddress)) > 0 {
			shared = append(shared, other)
		}
	}
	if len(shared) == 0 {
		return false, nil, nil
	}
	if staticIPv4(file, name).IsValid() {
		own = true
	} else {
		for _, other := range shared {
			if !staticIPv4(file, other).IsValid() {
				return false, nil, fmt.Errorf("NAT44-EI 下 %s 和 %s 都用动态地址（DHCP 或 PPPoE），不能同时做出口：EI 不按出口选地址，必须有一个出口用静态地址才能分开；或在系统页把 NAT 模式改成 NAT44-ED", name, other)
			}
		}
		convert = shared
	}
	if !live.EIContext {
		return false, nil, errors.New("NAT44-EI 下多个出口要用 nat_ei_context 插件给出口单独的地址池，VPP 没有加载它：重新运行安装脚本更新 VPP，或在系统页把 NAT 模式改成 NAT44-ED")
	}
	return own, convert, nil
}

// natReferences are the other NAT commands naming iface: static and identity mappings on its
// address, or NAT set up as inside and outside instead of as an output feature.
func natReferences(file *cliFile, iface string) []*cliLine {
	var found []*cliLine
	for _, line := range file.references(iface) {
		if len(line.words) > 0 && (line.words[0] == "nat44" || len(line.words) > 2 && keyword(line.words[0], "set") && keyword(line.words[1], "interface") && line.words[2] == "nat44") {
			found = append(found, line)
		}
	}
	return found
}

// natReason says why NAT cannot be turned on, or empty when it can.
func natReason(file *cliFile, live *liveState, iface *liveInterface) string {
	bd, bvi := fileBridge(file, iface.Name)
	switch {
	case kindOf(iface) == "loopback" || iface.BVI || bvi:
		return "loopback 和网桥的网关接口在局域网一侧，不能做出口"
	case iface.Bridge != 0 || bd != 0:
		return "接口在网桥里，二层接口不能做出口"
	case fileFamily(file, iface.Name, false).mode == modeNone:
		return "先给接口设置 IPv4 地址或 DHCP"
	case len(file.own(iface.Name, lineNATHairpin)) > 0:
		return "接口开着 NAT 回流，在局域网一侧，不能做出口"
	}
	for _, line := range natReferences(file, iface.Name) {
		if keyword(line.words[0], "set") {
			return "这个接口的 NAT 用其他方式配置：" + strings.TrimSpace(line.text)
		}
	}
	return ""
}

// SetNAT makes an interface an exit, translating what leaves by it, or stops that.
func (s *Service) SetNAT(name string, enable bool, user string) (*State, error) {
	return s.apply(user, func(file *cliFile, live *liveState) (*change, error) {
		iface, err := editable(file, live, name)
		if err != nil {
			return nil, err
		}
		pool, output := natLines(file, name)
		if enable == natEnabled(file, name) && (enable || len(pool)+len(output) == 0) {
			return nil, errors.New("出口设置没有变化")
		}
		mode, err := natModeOf(file, s.opts.CLIFile, live)
		if err != nil {
			return nil, err
		}
		if !enable {
			if refs := natReferences(file, name); len(refs) > 0 {
				return nil, fmt.Errorf("配置文件里还有引用 %s 的 NAT 命令，先删掉：%s", name, strings.TrimSpace(refs[0].text))
			}
			c := &change{file: file, description: "取消 " + name + " 的出口（NAT）"}
			if len(pool) == 0 {
				if own := exitPool(file, name); own != nil {
					removeOwnPool(file, c, mode, name, own)
					return c, nil
				}
			}
			if len(output) > 0 {
				c.steps = append(c.steps, step{natOutputCommand(mode, name, true), natOutputCommand(mode, name, false)})
			}
			if len(pool) > 0 {
				c.steps = append(c.steps, step{natAddressCommand(mode, name, true), natAddressCommand(mode, name, false)})
			}
			file.remove(append(pool, output...)...)
			return c, nil
		}
		if reason := natReason(file, live, iface); reason != "" {
			return nil, errors.New(reason)
		}
		c := &change{file: file, description: "把 " + name + " 设为出口（NAT）"}
		if err := addExit(file, live, c, mode, name); err != nil {
			return nil, err
		}
		return c, nil
	})
}

// addExit adds the lines and commands making name an exit to a change: the plugin's enable
// line if the file has none, the address pool and the output feature. Under NAT44-EI beside
// other exits, the pool is one of its own, or the others' move to their own (eiExitPlan).
func addExit(file *cliFile, live *liveState, c *change, mode natMode, name string) error {
	own, convert := false, []string(nil)
	if mode == natEI {
		var err error
		if own, convert, err = eiExitPlan(file, live, name); err != nil {
			return err
		}
	}
	for _, other := range convert {
		pool, output := natLines(file, other)
		addr, table := staticIPv4(file, other), freeTable(file, live)
		texts, steps := ownPoolSteps(other, addr, table, false)
		c.steps = append(c.steps, step{natAddressCommand(mode, other, true), natAddressCommand(mode, other, false)})
		c.steps = append(c.steps, steps...)
		at := output[len(output)-1] + 1
		file.insert(at, texts...)
		file.remove(pool...)
		c.description += "；" + other + " 改用自己的地址池 " + addr.String() + "（NAT44-EI 多出口），它上面的 NAT 会话会重建"
	}
	pool, output := natLines(file, name)
	enableLine := -1
	for i, line := range file.lines {
		if line.kind == lineNATEnable {
			enableLine = i
			break
		}
	}
	if enableLine < 0 {
		// The file is what VPP ran, so without the line the plugin is off.
		at := file.insertionPoint(name)
		file.insert(at, natEnableCommand(mode), natTimeoutCommand(mode))
		enableLine = at + 1
		c.steps = append(c.steps, step{natEnableCommand(mode), natDisableCommand(mode)}, step{natTimeoutCommand(mode), ""})
	}
	if own {
		addr, table := staticIPv4(file, name), freeTable(file, live)
		texts, steps := ownPoolSteps(name, addr, table, len(output) == 0)
		c.steps = append(c.steps, steps...)
		file.insert(file.insertionPoint(name, append(append([]int{enableLine}, pool...), output...)...), texts...)
		c.description += "，用自己的地址池 " + addr.String() + "（NAT44-EI 多出口）"
		return nil
	}
	var texts []string
	if len(pool) == 0 {
		texts = append(texts, natAddressCommand(mode, name, false))
		c.steps = append(c.steps, step{natAddressCommand(mode, name, false), natAddressCommand(mode, name, true)})
	}
	if len(output) == 0 {
		texts = append(texts, natOutputCommand(mode, name, false))
		c.steps = append(c.steps, step{natOutputCommand(mode, name, false), natOutputCommand(mode, name, true)})
	}
	file.insert(file.insertionPoint(name, append(append([]int{enableLine}, pool...), output...)...), texts...)
	return nil
}

// Hairpinning lets hosts on a LAN reach a port forward, or another NAT mapping, by the exit's
// outside address: the packet is translated as if it came from outside and sent back in, with
// the exit's address as its source. Without it such a packet leaves by the exit unchanged. It
// costs every IPv4 packet the interface receives a reassembly lookup and a check of its
// destination against the NAT addresses, roughly 75 clocks, so it is off unless turned on.

func hairpinEnabled(file *cliFile, iface string) bool {
	return len(file.own(iface, lineNATHairpin)) > 0
}

// hairpinReason says why hairpinning cannot be turned on for iface, or empty when it can.
func hairpinReason(file *cliFile, live *liveState, iface *liveInterface) string {
	bd, bvi := fileBridge(file, iface.Name)
	switch {
	case live.NAT == "":
		return "VPP 没有加载 NAT 插件"
	case !live.HairpinCLI:
		return "VPP 的 NAT 插件没有回流命令（补丁 0043/0044），重新运行安装脚本更新 VPP 后才能用"
	case len(file.find(lineNATEnable)) == 0:
		return "还没有出口，先把上行口设为出口"
	case natEnabled(file, iface.Name):
		return "出口不需要回流，在局域网一侧的接口（比如网桥的网关接口）上开"
	case (iface.Bridge != 0 && !iface.BVI) || (bd != 0 && !bvi):
		return "接口在网桥里，在网桥的网关接口上开"
	case fileFamily(file, iface.Name, false).mode == modeNone:
		return "先给接口设置 IPv4 地址"
	}
	for _, line := range natReferences(file, iface.Name) {
		if keyword(line.words[0], "set") {
			return "这个接口的 NAT 用其他方式配置：" + strings.TrimSpace(line.text)
		}
	}
	return ""
}

// SetHairpin turns hairpinning on or off for a LAN-side interface. It takes effect at once.
func (s *Service) SetHairpin(name string, enable bool, user string) (*State, error) {
	return s.apply(user, func(file *cliFile, live *liveState) (*change, error) {
		iface, err := editable(file, live, name)
		if err != nil {
			return nil, err
		}
		lines := file.own(name, lineNATHairpin)
		if enable == (len(lines) > 0) {
			return nil, errors.New("回流设置没有变化")
		}
		mode, err := natModeOf(file, s.opts.CLIFile, live)
		if err != nil {
			return nil, err
		}
		if !enable {
			c := &change{file: file, description: "关闭 " + name + " 的 NAT 回流"}
			if live.Hairpin[name] {
				c.steps = append(c.steps, step{natHairpinCommand(mode, name, true), natHairpinCommand(mode, name, false)})
			}
			file.remove(lines...)
			return c, nil
		}
		if reason := hairpinReason(file, live, iface); reason != "" {
			return nil, errors.New(reason)
		}
		c := &change{file: file, description: "开启 " + name + " 的 NAT 回流：局域网内用出口地址访问端口转发时转回局域网"}
		if !live.Hairpin[name] {
			c.steps = append(c.steps, step{natHairpinCommand(mode, name, false), natHairpinCommand(mode, name, true)})
		}
		// After the plugin is enabled and the exits are set up, as the installer writes it.
		after := file.find(lineNATEnable, lineNATAddress, lineNATOutput)
		file.insert(file.insertionPoint(name, after...), natHairpinCommand(mode, name, false))
		return c, nil
	})
}
