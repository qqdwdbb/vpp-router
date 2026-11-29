package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strings"
)

// IPv6 over PPPoE. VPP handles router advertisements on Ethernet interfaces only (ip6_ra.c,
// rd_cp.c): a PPPoX interface takes no SLAAC address or default route from them, and
// "ip6 nd IF ra-suppress" fails on it. So a client line always has add-default-route6: the
// plugin routes ::/0 via the IPv6CP peer's link-local address itself. The LAN prefix comes
// from DHCPv6-PD, which works on the PPPoX interface; when the client is created the
// delegation can move there from the interface it dials on, and moves back when it is
// deleted. pd-sync, which publishes the prefix on the LAN only while ::/0 leaves by its
// wan_interface, follows.

// pdLine finds iface's "dhcp6 pd client IF prefix group G": the line's index and the group,
// or -1.
func pdLine(file *cliFile, iface string) (int, string) {
	for i, line := range file.lines {
		f := strings.Fields(line.text)
		if line.kind == lineOther && len(f) == 7 && f[0] == "dhcp6" && f[1] == "pd" && f[2] == "client" &&
			f[3] == iface && f[4] == "prefix" && f[5] == "group" {
			return i, f[6]
		}
	}
	return -1, ""
}

func pdCommand(iface, group string, disable bool) string {
	if disable {
		return "dhcp6 pd client " + iface + " disable"
	}
	return "dhcp6 pd client " + iface + " prefix group " + group
}

// slaacLine is iface's SLAAC line and whether it takes the default route, or -1.
func slaacLine(file *cliFile, iface string) (int, bool) {
	for _, i := range file.own(iface, lineSLAAC) {
		return i, strings.HasSuffix(strings.TrimSpace(file.lines[i].text), " default-route")
	}
	return -1, false
}

// slaacSteps switch iface's live SLAAC between with and without the default route.
func slaacSteps(iface string, route bool) []step {
	plain := "ip6 nd address autoconfig " + iface
	if route {
		return []step{{slaacCommand(iface, true), plain}, {slaacCommand(iface, false), slaacCommand(iface, true)}}
	}
	return []step{{slaacCommand(iface, true), slaacCommand(iface, false)}, {plain, slaacCommand(iface, true)}}
}

// ipv6ToPPPoE moves the delegation of base to the new client name, whose line the file has.
// base's SLAAC keeps its address but no longer takes the default route, which would share
// ::/0 with the session's.
func ipv6ToPPPoE(file *cliFile, c *change, base, name string) error {
	i, group := pdLine(file, base)
	if i < 0 {
		return fmt.Errorf("%s 上没有 IPv6 前缀委派（dhcp6 pd client），没有可以移到 %s 的", base, name)
	}
	file.remove(i)
	c.steps = append(c.steps, step{pdCommand(base, group, true), pdCommand(base, group, false)})
	file.insert(file.own(name, linePPPoE)[0]+1, pdCommand(name, group, false))
	c.steps = append(c.steps, step{pdCommand(name, group, false), pdCommand(name, group, true)})
	if j, route := slaacLine(file, base); j >= 0 && route {
		file.replace(j, "ip6 nd address autoconfig "+base)
		c.steps = append(c.steps, slaacSteps(base, false)...)
	}
	c.pdSync = &pdSyncMove{from: base, to: name}
	c.description += fmt.Sprintf("，IPv6 前缀委派（%s）和 LAN 前缀发布从 %s 移到 %s", group, base, name)
	return nil
}

// ipv6FromPPPoE moves a client's delegation back to base when the client is deleted: before
// is the step deleting the client's PD client, after the steps once the client has gone.
func ipv6FromPPPoE(file *cliFile, c *change, name, base string) (before []step, after []step) {
	i, group := pdLine(file, name)
	if i < 0 {
		return nil, nil
	}
	file.remove(i)
	before = []step{{pdCommand(name, group, true), pdCommand(name, group, false)}}
	file.insert(file.insertionPoint(base), pdCommand(base, group, false))
	after = []step{{pdCommand(base, group, false), pdCommand(base, group, true)}}
	if j, route := slaacLine(file, base); j >= 0 && !route {
		file.replace(j, slaacCommand(base, false))
		after = append(after, slaacSteps(base, true)...)
	}
	c.pdSync = &pdSyncMove{from: name, to: base}
	c.description += fmt.Sprintf("，IPv6 前缀委派（%s）和 LAN 前缀发布移回 %s", group, base)
	return before, after
}

// isPDLineOf tells the delegation line of iface, which deleting a client moves, from other
// references to it.
func isPDLineOf(line *cliLine, iface string) bool {
	f := strings.Fields(line.text)
	return len(f) == 7 && f[0] == "dhcp6" && f[1] == "pd" && f[2] == "client" && f[3] == iface
}

// pd-sync's configuration: wan_interface is changed in place, keeping the rest of the file as
// it is.

// pdSyncMove is a change of pd-sync's wan_interface a change makes.
type pdSyncMove struct{ from, to string }

// PDSyncFollow is what a pending change did to pd-sync, for its rollback.
type PDSyncFollow struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Changed bool   `json:"changed"`
}

var wanInterfaceField = regexp.MustCompile(`("wan_interface"\s*:\s*")([^"]*)(")`)

// setPDSyncWAN changes wan_interface from from to to; false when the file is missing or names
// another interface.
func setPDSyncWAN(path, from, to string) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	match := wanInterfaceField.FindSubmatchIndex(data)
	if match == nil || string(data[match[4]:match[5]]) != from {
		return false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	changed := append(append(append([]byte{}, data[:match[4]]...), to...), data[match[5]:]...)
	pd := regexp.MustCompile(`("pppoe_pd"\s*:\s*)(true|false)`)
	changed = pd.ReplaceAll(changed, []byte("${1}"+fmt.Sprint(strings.HasPrefix(to, "pppoe"))))
	return true, writeFileAtomic(path, changed, info.Mode().Perm())
}

// pdSyncNames tells whether pd-sync's configuration has wan_interface iface.
func pdSyncNames(path, iface string) bool {
	if path == "" {
		return false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	match := wanInterfaceField.FindSubmatch(data)
	return match != nil && string(match[2]) == iface
}

func (s *Service) restartPDSync() error {
	if s.opts.PDSyncUnit == "" {
		return nil
	}
	return s.run("systemctl", "restart", s.opts.PDSyncUnit)
}

// followPDSync points pd-sync at the interface the delegation moved to, and restarts it.
func (s *Service) followPDSync(move pdSyncMove) error {
	f := &PDSyncFollow{From: move.from, To: move.to}
	s.pending.PDSync = f
	changed, err := setPDSyncWAN(s.opts.PDSync, move.from, move.to)
	if err != nil {
		return err
	}
	f.Changed = changed
	if !changed {
		return nil
	}
	return s.restartPDSync()
}

// unfollowPDSync puts pd-sync back.
func (s *Service) unfollowPDSync(f *PDSyncFollow) error {
	if !f.Changed {
		return nil
	}
	if _, err := setPDSyncWAN(s.opts.PDSync, f.To, f.From); err != nil {
		log.Printf("pd-sync: %v", err)
		return fmt.Errorf("pd-sync 的 wan_interface 没有改回 %s：%w", f.From, err)
	}
	if err := s.restartPDSync(); err != nil {
		return fmt.Errorf("pd-sync 没有重启：%w", err)
	}
	return nil
}
