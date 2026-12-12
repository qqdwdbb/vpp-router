package gate

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.fd.io/govpp/api"
	"go.fd.io/govpp/binapi/acl_types"
	"go.fd.io/govpp/binapi/fib_types"
	"go.fd.io/govpp/binapi/ip"
	"go.fd.io/govpp/binapi/ip_types"
	"go.fd.io/govpp/binapi/vlib"
)

// The dns_intercept plugin (plugins/dns-intercept) reads a packet's L4 protocol and
// destination port, where ABF matches a whole ACL on every packet of the interface to find
// port 53. A steered query is looked up in a table of Gate's own, named like the ACL would
// be, whose default route leads to Linux. Without the plugin ABF does the same work.

// hijackTable is a FIB table of one address family.
type hijackTable struct {
	ID   uint32
	Is6  bool
	Name string
}

// hijackSelection is the plugin's configuration of one interface and address family.
type hijackSelection struct {
	Interface string
	Is6       bool
	Table     uint32
}

// hijackVPP is what the interception needs from VPP.
type hijackVPP interface {
	cli(command string) (string, error)
	hijackTables() ([]hijackTable, error)
	setHijackTable(table hijackTable, add bool) error
	// setHijackRoute makes the policy's next hop the table's only default route.
	setHijackRoute(policy vppHijackPolicy) error
	// syncABFHijack makes ABF hold exactly these policies.
	syncABFHijack(wanted []vppHijackPolicy) error
}

// The plugin prints one such line per interface and family, then indented prefixes.
var hijackSelectionRe = regexp.MustCompile(`^(\S+) ip([46]) table (\d+) port \d+$`)

// hijackSelections reads the plugin's configuration; false means VPP does not have it.
func hijackSelections(v hijackVPP) ([]hijackSelection, bool, error) {
	out, err := v.cli("show dns intercept")
	if err != nil {
		return nil, false, err
	}
	var selections []hijackSelection
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, " ") {
			continue
		}
		if strings.Contains(line, "unknown input") {
			return nil, false, nil
		}
		match := hijackSelectionRe.FindStringSubmatch(strings.TrimSpace(line))
		if match == nil {
			return nil, false, fmt.Errorf("show dns intercept: unexpected line %q", line)
		}
		table, err := strconv.ParseUint(match[3], 10, 32)
		if err != nil {
			return nil, false, err
		}
		selections = append(selections, hijackSelection{Interface: match[1], Is6: match[2] == "6", Table: uint32(table)})
	}
	return selections, true, nil
}

// pluginCanHold says whether the plugin can express the policies: it keeps one selection per
// interface and family, while ABF stacks any number of policies.
func pluginCanHold(wanted []vppHijackPolicy) bool {
	seen := map[hijackSelection]bool{}
	for _, policy := range wanted {
		key := hijackSelection{Interface: policy.Interface, Is6: policy.Via.Is6()}
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func familyWord(is6 bool) string {
	if is6 {
		return "ip6"
	}
	return "ip4"
}

// hijackCommand is the policy's rules as the plugin's command. The plugin checks exemptions
// before sources, the order the rules are in.
func hijackCommand(policy vppHijackPolicy) string {
	words := []string{"dns intercept", policy.Interface, familyWord(policy.Via.Is6()), "table", fmt.Sprint(policy.ID), "port 53"}
	var seen []string
	add := func(word, prefix string) {
		// UDP and TCP have a rule each; the plugin takes both at once.
		if text := word + " " + prefix; !slices.Contains(seen, text) {
			seen = append(seen, text)
		}
	}
	for _, rule := range policy.Rules {
		switch {
		case rule.IsPermit == acl_types.ACL_ACTION_API_PERMIT:
			add("src", rule.SrcPrefix.String())
		case rule.SrcPrefix.Len > 0:
			add("exempt-src", rule.SrcPrefix.String())
		default:
			add("exempt-dst", rule.DstPrefix.String())
		}
	}
	return strings.Join(append(words, seen...), " ")
}

// hijackCLI runs a command that prints nothing unless it fails.
func hijackCLI(v hijackVPP, command string) error {
	out, err := v.cli(command)
	if err != nil {
		return err
	}
	if out = strings.TrimSpace(out); out != "" {
		return fmt.Errorf("%s: %s", strings.Join(strings.Fields(command)[:4], " "), out)
	}
	return nil
}

// syncVPPHijack makes VPP intercept exactly what the policies say, with the plugin when it is
// there and ABF otherwise. The new way is in place before the old one goes: the plugin runs
// ahead of ABF on the interface, so while both are there nothing changes for a query.
func syncVPPHijack(v hijackVPP, wanted []vppHijackPolicy) error {
	selections, plugin, err := hijackSelections(v)
	if err != nil {
		return err
	}
	if plugin && pluginCanHold(wanted) {
		if err := syncPluginHijack(v, selections, wanted); err != nil {
			return err
		}
		return v.syncABFHijack(nil)
	}
	if err := v.syncABFHijack(wanted); err != nil {
		return err
	}
	if plugin {
		return syncPluginHijack(v, selections, nil)
	}
	return nil
}

func syncPluginHijack(v hijackVPP, selections []hijackSelection, wanted []vppHijackPolicy) error {
	tables, err := v.hijackTables()
	if err != nil {
		return err
	}
	type tableKey struct {
		id  uint32
		is6 bool
	}
	// Tables are told apart by name, as ACLs are by tag.
	owned, taken := map[tableKey]hijackTable{}, map[tableKey]bool{}
	for _, table := range tables {
		key := tableKey{table.ID, table.Is6}
		if strings.HasPrefix(table.Name, vppHijackTagPrefix) {
			owned[key] = table
		} else {
			taken[key] = true
		}
	}
	// Find every conflict first, so that a refusal leaves VPP as it was.
	want, keep := map[hijackSelection]bool{}, map[tableKey]bool{}
	for _, policy := range wanted {
		key := tableKey{policy.ID, policy.Via.Is6()}
		if taken[key] {
			return fmt.Errorf("%s table %d belongs to something else", familyWord(key.is6), key.id)
		}
		want[hijackSelection{Interface: policy.Interface, Is6: key.is6}] = true
		keep[key] = true
	}
	for _, s := range selections {
		if _, ours := owned[tableKey{s.Table, s.Is6}]; !ours && want[hijackSelection{Interface: s.Interface, Is6: s.Is6}] {
			return fmt.Errorf("%s DNS on %s is already intercepted by something else (table %d)", familyWord(s.Is6), s.Interface, s.Table)
		}
	}
	for _, policy := range wanted {
		key := tableKey{policy.ID, policy.Via.Is6()}
		if _, exists := owned[key]; !exists {
			if err := v.setHijackTable(hijackTable{ID: key.id, Is6: key.is6, Name: policy.Tag}, true); err != nil {
				return err
			}
		}
		// The route comes before the selection that sends queries to it.
		if err := v.setHijackRoute(policy); err != nil {
			return err
		}
		if err := hijackCLI(v, hijackCommand(policy)); err != nil {
			return err
		}
	}
	for _, s := range selections {
		if _, ours := owned[tableKey{s.Table, s.Is6}]; ours && !want[hijackSelection{Interface: s.Interface, Is6: s.Is6}] {
			if err := hijackCLI(v, fmt.Sprintf("dns intercept %s %s disable", s.Interface, familyWord(s.Is6))); err != nil {
				return err
			}
		}
	}
	for key, table := range owned {
		if !keep[key] {
			if err := v.setHijackTable(table, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *vppAPISession) cli(command string) (string, error) {
	reply := &vlib.CliInbandReply{}
	err := s.ch.SendRequest(&vlib.CliInband{Cmd: command}).ReceiveReply(reply)
	// A command VPP does not know, or one that fails, says so in its output.
	var failure api.VPPApiError
	if errors.As(err, &failure) && reply.Reply != "" {
		return reply.Reply, nil
	}
	return reply.Reply, checkRetval("VPP CLI", reply.Retval, err)
}

func (s *vppAPISession) hijackTables() ([]hijackTable, error) {
	details, err := dumpAll(s.ch, &ip.IPTableDump{}, func() (*ip.IPTableDetails, api.Message) {
		d := &ip.IPTableDetails{}
		return d, d
	})
	if err != nil {
		return nil, err
	}
	var tables []hijackTable
	for _, d := range details {
		tables = append(tables, hijackTable{ID: d.Table.TableID, Is6: d.Table.IsIP6, Name: strings.TrimRight(d.Table.Name, "\x00")})
	}
	return tables, nil
}

func (s *vppAPISession) setHijackTable(table hijackTable, add bool) error {
	if !add {
		// VPP does not take the route out with the table: the next table in the same slot
		// would find it there, not install its own, and drop every query.
		reply := &ip.IPRouteAddDelReply{}
		err := s.ch.SendRequest(&ip.IPRouteAddDel{Route: ip.IPRoute{TableID: table.ID, Prefix: anyPrefix(table.Is6)}}).ReceiveReply(reply)
		if err := checkRetval("DNS interception route", reply.Retval, err); err != nil {
			return err
		}
	}
	reply := &ip.IPTableAddDelReply{}
	err := s.ch.SendRequest(&ip.IPTableAddDel{IsAdd: add, Table: ip.IPTable{TableID: table.ID, IsIP6: table.Is6, Name: table.Name}}).ReceiveReply(reply)
	return checkRetval(fmt.Sprintf("%s table %d", familyWord(table.Is6), table.ID), reply.Retval, err)
}

func (s *vppAPISession) setHijackRoute(policy vppHijackPolicy) error {
	ifaces, err := s.dumpInterfaces()
	if err != nil {
		return err
	}
	s.ifaces = ifaces
	if _, ok := ifaces[policy.Interface]; !ok {
		return fmt.Errorf("%w: %s", errVPPInterfaceMissing, policy.Interface)
	}
	viaIndex, err := hijackViaIndex(policy, ifaces)
	if err != nil {
		return err
	}
	proto := fib_types.FIB_API_PATH_NH_PROTO_IP4
	if policy.Via.Is6() {
		proto = fib_types.FIB_API_PATH_NH_PROTO_IP6
	}
	nh := ip_types.NewAddress(net.IP(policy.Via.AsSlice()))
	reply := &ip.IPRouteAddDelReply{}
	err = s.ch.SendRequest(&ip.IPRouteAddDel{IsAdd: true, Route: ip.IPRoute{
		TableID: policy.ID, Prefix: anyPrefix(policy.Via.Is6()), NPaths: 1,
		Paths: []fib_types.FibPath{{SwIfIndex: viaIndex, Weight: 1, Proto: proto, Nh: fib_types.FibPathNh{Address: nh.Un}}},
	}}).ReceiveReply(reply)
	return checkRetval("DNS interception route", reply.Retval, err)
}
