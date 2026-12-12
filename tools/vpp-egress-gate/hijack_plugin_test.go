package gate

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// fakeHijackVPP keeps tables, default routes, the plugin's selections and ABF's policies, and
// refuses what VPP would: a selection whose table has no route yet would lose queries, and a
// table still selected must not go.
type fakeHijackVPP struct {
	t          *testing.T
	noPlugin   bool
	noABF      bool
	tables     []hijackTable
	routes     map[string]netip.Addr
	selections map[string]string // "loop0 ip4" to the whole command
	abf        []string
	log        []string
	fail       string
}

func newFakeHijack(t *testing.T) *fakeHijackVPP {
	return &fakeHijackVPP{t: t, tables: []hijackTable{{0, false, "ipv4-VRF:0"}, {0, true, "ipv6-VRF:0"}},
		routes: map[string]netip.Addr{}, selections: map[string]string{}}
}

func tableKeyOf(id uint32, is6 bool) string { return fmt.Sprintf("%s %d", familyWord(is6), id) }

func (f *fakeHijackVPP) did(what string) error {
	f.log = append(f.log, what)
	if f.fail != "" && strings.HasPrefix(what, f.fail) {
		return errors.New("refused")
	}
	return nil
}

func (f *fakeHijackVPP) cli(command string) (string, error) {
	if f.noPlugin {
		return "show: unknown input `dns intercept'\n", nil
	}
	if command == "show dns intercept" {
		var keys []string
		for key := range f.selections {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		out := ""
		for _, key := range keys {
			out += fmt.Sprintf("%s table %s port 53\r\n  src 10.0.0.0/24\r\n  exempt-src\r\n  exempt-dst\r\n", key, strings.Fields(f.selections[key])[5])
		}
		return out, nil
	}
	if err := f.did(command); err != nil {
		return "dns intercept: " + err.Error(), nil
	}
	words := strings.Fields(command)
	key := words[2] + " " + words[3]
	if words[4] == "disable" {
		delete(f.selections, key)
		return "", nil
	}
	if _, ok := f.routes[words[3]+" "+words[5]]; !ok {
		f.t.Errorf("%s selected before its table has a route", key)
	}
	f.selections[key] = command
	return "", nil
}

func (f *fakeHijackVPP) hijackTables() ([]hijackTable, error) { return slices.Clone(f.tables), nil }

func (f *fakeHijackVPP) setHijackTable(table hijackTable, add bool) error {
	if err := f.did(fmt.Sprintf("table %s %s %v", tableKeyOf(table.ID, table.Is6), table.Name, add)); err != nil {
		return err
	}
	if add {
		f.tables = append(f.tables, table)
		return nil
	}
	for key, command := range f.selections {
		if strings.HasSuffix(key, familyWord(table.Is6)) && strings.Fields(command)[5] == fmt.Sprint(table.ID) {
			f.t.Errorf("table %d removed while %s uses it", table.ID, key)
		}
	}
	f.tables = slices.DeleteFunc(f.tables, func(h hijackTable) bool { return h.ID == table.ID && h.Is6 == table.Is6 })
	delete(f.routes, tableKeyOf(table.ID, table.Is6))
	return nil
}

func (f *fakeHijackVPP) setHijackRoute(policy vppHijackPolicy) error {
	if err := f.did(fmt.Sprintf("route %s %s", tableKeyOf(policy.ID, policy.Via.Is6()), policy.Via)); err != nil {
		return err
	}
	f.routes[tableKeyOf(policy.ID, policy.Via.Is6())] = policy.Via
	return nil
}

func (f *fakeHijackVPP) syncABFHijack(wanted []vppHijackPolicy) error {
	if f.noABF {
		if len(wanted) == 0 {
			return nil
		}
		return errVPPHijackUnsupported
	}
	if err := f.did(fmt.Sprintf("abf %d", len(wanted))); err != nil {
		return err
	}
	f.abf = nil
	for _, policy := range wanted {
		f.abf = append(f.abf, policy.Tag)
	}
	return nil
}

func hijackEntry(name string, values ...string) HijackVPPEntry {
	entry := HijackVPPEntry{Interface: name}
	for _, value := range values {
		if strings.Contains(value, "/") {
			entry.Sources = append(entry.Sources, netip.MustParsePrefix(value))
		} else {
			entry.Via = append(entry.Via, netip.MustParseAddr(value))
		}
	}
	return entry
}

func dualStackHijack() []vppHijackPolicy {
	return vppHijackPolicies(&GateFile{
		Listen:    []Upstream{{Host: "10.61.30.3", Port: 1053}},
		HijackVPP: []HijackVPPEntry{hijackEntry("loop0", "10.61.30.2", "fd00::2", "10.61.30.0/24", "fd00::/64")},
	})
}

func TestHijackCommandSaysWhatTheRulesSay(t *testing.T) {
	policies := dualStackHijack()
	want := []string{
		"dns intercept loop0 ip4 table 5300 port 53 exempt-src 10.61.30.2/32 exempt-src 10.61.30.3/32 " +
			"exempt-dst 224.0.0.0/4 exempt-dst 255.255.255.255/32 src 10.61.30.0/24",
		"dns intercept loop0 ip6 table 5301 port 53 exempt-src fd00::2/128 exempt-dst ff00::/8 exempt-dst fe80::/10 src fd00::/64",
	}
	for i, policy := range policies {
		if got := hijackCommand(policy); got != want[i] {
			t.Fatalf("got\n%s\nwant\n%s", got, want[i])
		}
	}
	// Clients anywhere are still sources, not an exemption of everything.
	all := vppHijackPolicies(&GateFile{HijackVPP: []HijackVPPEntry{hijackEntry("loop0", "10.61.30.2", "0.0.0.0/0")}})
	if got := hijackCommand(all[0]); !strings.HasSuffix(got, " src 0.0.0.0/0") {
		t.Fatal(got)
	}
}

func TestHijackReplacesABFWithPlugin(t *testing.T) {
	f := newFakeHijack(t)
	f.abf = []string{"gate-dns-5300"}
	if err := syncVPPHijack(f, dualStackHijack()); err != nil {
		t.Fatal(err)
	}
	if len(f.selections) != 2 || len(f.abf) != 0 || f.routes["ip4 5300"].String() != "10.61.30.2" || f.routes["ip6 5301"].String() != "fd00::2" {
		t.Fatalf("selections %v abf %v routes %v", f.selections, f.abf, f.routes)
	}
	if f.log[len(f.log)-1] != "abf 0" {
		t.Fatalf("ABF went before the plugin took over: %v", f.log)
	}
	// Again, with what Gate made already there: no second table, nothing taken away.
	f.log = nil
	if err := syncVPPHijack(f, dualStackHijack()); err != nil {
		t.Fatal(err)
	}
	for _, what := range f.log {
		if strings.HasPrefix(what, "table") || strings.HasSuffix(what, "disable") {
			t.Fatalf("repeated sync did %q", what)
		}
	}
	// Gate stops.
	if err := syncVPPHijack(f, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.selections) != 0 || len(f.tables) != 2 || len(f.routes) != 0 {
		t.Fatalf("left selections %v tables %v", f.selections, f.tables)
	}
}

func TestHijackFollowsEntryChanges(t *testing.T) {
	f := newFakeHijack(t)
	if err := syncVPPHijack(f, dualStackHijack()); err != nil {
		t.Fatal(err)
	}
	moved := vppHijackPolicies(&GateFile{HijackVPP: []HijackVPPEntry{hijackEntry("loop10", "10.61.40.2", "10.61.40.0/24")}})
	if err := syncVPPHijack(f, moved); err != nil {
		t.Fatal(err)
	}
	if len(f.selections) != 1 || !strings.Contains(f.selections["loop10 ip4"], "src 10.61.40.0/24") ||
		f.routes["ip4 5300"].String() != "10.61.40.2" || len(f.tables) != 3 {
		t.Fatalf("selections %v routes %v tables %v", f.selections, f.routes, f.tables)
	}
}

func TestHijackUsesABFWithoutPlugin(t *testing.T) {
	f := newFakeHijack(t)
	f.noPlugin = true
	if err := syncVPPHijack(f, dualStackHijack()); err != nil {
		t.Fatal(err)
	}
	if len(f.abf) != 2 || len(f.tables) != 2 {
		t.Fatalf("abf %v tables %v", f.abf, f.tables)
	}
	f.noABF = true
	if err := syncVPPHijack(f, dualStackHijack()); !errors.Is(err, errVPPHijackUnsupported) {
		t.Fatalf("err %v", err)
	}
	if err := syncVPPHijack(f, nil); err != nil {
		t.Fatalf("stopping without either: %v", err)
	}
}

func TestHijackPluginNeedsNoABF(t *testing.T) {
	f := newFakeHijack(t)
	f.noABF = true
	if err := syncVPPHijack(f, dualStackHijack()); err != nil || len(f.selections) != 2 {
		t.Fatalf("err %v selections %v", err, f.selections)
	}
}

// The plugin has one selection per interface and family; two next hops there need ABF.
func TestHijackTwoPoliciesOnOneInterfaceUseABF(t *testing.T) {
	f := newFakeHijack(t)
	if err := syncVPPHijack(f, dualStackHijack()); err != nil {
		t.Fatal(err)
	}
	two := vppHijackPolicies(&GateFile{HijackVPP: []HijackVPPEntry{
		hijackEntry("loop0", "10.61.30.2", "10.61.30.0/24"), hijackEntry("loop0", "10.61.30.9", "10.61.31.0/24")}})
	if err := syncVPPHijack(f, two); err != nil {
		t.Fatal(err)
	}
	if len(f.abf) != 2 || len(f.selections) != 0 || len(f.tables) != 2 {
		t.Fatalf("abf %v selections %v tables %v", f.abf, f.selections, f.tables)
	}
}

func TestHijackLeavesOthersAlone(t *testing.T) {
	for name, set := range map[string]func(*fakeHijackVPP){
		"table": func(f *fakeHijackVPP) { f.tables = append(f.tables, hijackTable{5301, true, "ipv6-VRF:5301"}) },
		"selection": func(f *fakeHijackVPP) {
			f.tables = append(f.tables, hijackTable{53, true, "ipv6-VRF:53"})
			f.selections["loop0 ip6"] = "dns intercept loop0 ip6 table 53 port 53 src fd00::/64"
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHijack(t)
			f.abf = []string{"gate-dns-5300"}
			set(f)
			if err := syncVPPHijack(f, dualStackHijack()); err == nil || !strings.Contains(err.Error(), "something else") {
				t.Fatalf("err %v", err)
			}
			if len(f.log) != 0 || len(f.abf) != 1 {
				t.Fatalf("a refusal changed VPP: %v", f.log)
			}
		})
	}
	// On another interface it is none of Gate's business, also when Gate stops.
	f := newFakeHijack(t)
	f.tables = append(f.tables, hijackTable{53, false, "ipv4-VRF:53"})
	f.selections["loop9 ip4"] = "dns intercept loop9 ip4 table 53 port 53 src 10.9.0.0/24"
	for _, wanted := range [][]vppHijackPolicy{dualStackHijack(), nil} {
		if err := syncVPPHijack(f, wanted); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.selections) != 1 || len(f.tables) != 3 {
		t.Fatalf("selections %v tables %v", f.selections, f.tables)
	}
}

func TestHijackFailureKeepsABF(t *testing.T) {
	for _, step := range []string{"table", "route", "dns intercept"} {
		f := newFakeHijack(t)
		f.abf, f.fail = []string{"gate-dns-5300"}, step
		if err := syncVPPHijack(f, dualStackHijack()); err == nil {
			t.Fatalf("%s: no error", step)
		}
		if len(f.abf) != 1 {
			t.Fatalf("%s: ABF removed although the plugin is not set up", step)
		}
		f.fail = ""
		if err := syncVPPHijack(f, dualStackHijack()); err != nil || len(f.selections) != 2 || len(f.abf) != 0 {
			t.Fatalf("%s: retry: %v", step, err)
		}
	}
}
