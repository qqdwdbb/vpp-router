package gate

import (
	"encoding/json"
	"net"
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestDiagnosisDomain(t *testing.T) {
	m := Mapping{Set: "video", Via: "10.0.0.1", Interface: "wg1"}
	other := Mapping{Set: "other", Via: "10.0.0.2", Interface: "wg2"}
	up := Upstream{"::1", 5353}
	c := &Controller{config: &Config{DNSUpstreamPolicy: "first-upstream"}, rules: []Rule{
		{Pattern: "example.org", Match: "suffix", Targets: []Target{{Mapping: m}}},
		{Pattern: "video", Match: "contains", Targets: []Target{{Mapping: other}}, Upstream: &up},
	}}
	fallback := Upstream{"127.0.0.1", 53}
	d := c.diagnose(" Video.Example.ORG. ", fallback)
	if d.Target != "video.example.org" || len(d.Matches) != 2 || len(d.DNS) != 2 || d.DNS[0].Rule != "video" || d.DNS[0].DNSRule != "other" || d.DNS[0].Upstream != "[::1]:5353" || !d.DNS[1].Suppressed {
		t.Fatalf("%+v", d)
	}
	m.Set, m.Via = "video6", "2001:db8::1"
	c.rules = append(c.rules, Rule{Pattern: "example.org", Match: "suffix", Targets: []Target{{Mapping: m}}})
	if got := c.diagnose("video.example.org", fallback).DNS[1]; got.Rule != "video6" || got.Suppressed {
		t.Fatalf("%+v", got)
	}
	if got := c.diagnose("unmatched.test", fallback); len(got.Matches) != 0 || got.DNS[0].Upstream != "127.0.0.1:53" || got.DNS[1].Suppressed {
		t.Fatalf("%+v", got)
	}
	for _, target := range []string{"", "a..b", "https://example.org", "300.0.0.1", "fe80::1%eth0", "a.test.."} {
		if c.diagnose(target, fallback).Error == "" {
			t.Errorf("accepted %q", target)
		}
	}
}

func TestDiagnosisIP(t *testing.T) {
	m := Mapping{Set: "proxy", Interface: "tap0", Via: "10.0.0.1", FakeIP: "198.18.0.0/15"}
	n := Mapping{Set: "vpn", Interface: "wg1", Via: "2001:db8::1"}
	cfg := &Config{Mappings: []Mapping{m, n}, StaticPrefixes: map[MappingKey]map[string]struct{}{m.Key(): {m.FakeIP: {}}, n.Key(): {"2001:db8::/32": {}}},
		FakeIPPools: map[netip.Prefix]FakeIPPool{netip.MustParsePrefix(m.FakeIP): {Mapping: m.Key()}}, ExcludePrefixes: []string{"2001:db8::2/128"}}
	key := SeenKey{Kind: 3, Domain: "example.org", Mapping: n.Key(), Prefix: "2001:db8::2/128"}
	c := &Controller{config: cfg, Seen: map[SeenKey]int64{key: 100}}
	if d := c.diagnose("198.18.1.1", Upstream{}); len(d.Matches) != 1 || d.Matches[0].Kind != "pool" {
		t.Fatalf("%+v", d)
	}
	d := c.diagnose("2001:db8::2", Upstream{})
	if !d.Excluded || len(d.Matches) != 2 || d.Matches[0].Pattern != "example.org" || d.Matches[1].Kind != "range" || len(c.Seen) != 1 || c.Seen[key] != 100 {
		t.Fatalf("%+v", d)
	}
}

func TestDiagnosisSocket(t *testing.T) {
	cfg := &Config{StateSocket: filepath.Join(t.TempDir(), "s")}
	stop := make(chan struct{})
	defer close(stop)
	up, _ := lossyUpstream(t, func(query []byte, n int) [][]byte { return [][]byte{answerFor(query)} })
	c := &Controller{config: cfg}
	if err := startDiagnosisServer(cfg, c, NewGate(c, up), stop); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("unix", cfg.StateSocket+".diagnose", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Second))
	if err := json.NewEncoder(conn).Encode("example.net"); err != nil {
		t.Fatal(err)
	}
	var d Diagnosis
	if err := json.NewDecoder(conn).Decode(&d); err != nil || d.Target != "example.net" || len(d.DNS) != 2 {
		t.Fatalf("%v %+v", err, d)
	}
}

func TestDiagnosisOverlap(t *testing.T) {
	a := Mapping{Set: "first", Enabled: true, Interface: "wg1", Via: "10.0.0.1"}
	b := Mapping{Set: "second", Enabled: true, Interface: "wg2", Via: "10.0.0.2"}
	cfg := &Config{Mappings: []Mapping{a, b}, OverlapPolicy: "first", StaticPrefixes: map[MappingKey]map[string]struct{}{
		a.Key(): {"192.0.2.0/24": {}}, b.Key(): {"192.0.2.0/25": {}},
	}}
	c := &Controller{config: cfg}
	check := func(want string) {
		t.Helper()
		d := c.diagnose("192.0.2.1", Upstream{})
		if d.Conflict || len(d.Matches) != 2 || len(d.Expected) != 1 || d.Expected[0].Interface != want {
			t.Fatalf("%+v", d)
		}
	}
	check("wg1")
	cfg.OverlapPolicy = "error"
	check("wg2")
	cfg.StaticPrefixes[b.Key()] = map[string]struct{}{"192.0.2.0/24": {}}
	cfg.staticIndex = nil
	if d := c.diagnose("192.0.2.1", Upstream{}); !d.Conflict || len(d.Expected) != 0 {
		t.Fatalf("%+v", d)
	}
}

func TestDiagnosisLiveAnswers(t *testing.T) {
	up, count := lossyUpstream(t, func(query []byte, _ int) [][]byte {
		msg, err := Decode(query)
		if err != nil {
			return nil
		}
		q := parsedQ{[]string{"www", "example", "org"}, msg.Question.Type, 1}
		alias := []string{"edge", "example", "org"}
		addr := []byte{192, 0, 2, 5}
		if q.typ == 28 {
			addr = netip.MustParseAddr("2001:db8::5").AsSlice()
		}
		records := []parsedRR{{name: q.name, kind: 5, class: 1, ttl: 120, names: [][]string{alias}}, {name: alias, kind: q.typ, class: 1, ttl: 90, raw: addr}}
		return [][]byte{encodeDNS(msg.ID, 0x8180, []parsedQ{q}, 2, 0, 0, records)}
	})
	m := Mapping{Enabled: true, Set: "media", Interface: "wg1", Via: "10.0.0.1", Via6: "2001:db8:1::1"}
	c := &Controller{config: &Config{Mappings: []Mapping{m}}, rules: []Rule{{Source: "media.domains", Pattern: "example.org", Match: "suffix", Targets: []Target{{Mapping: m}}}}}
	g := NewGate(c, up)
	defer g.Shutdown()
	got := c.liveDiagnosis("www.example.org", g)
	if count.Load() != 2 || len(c.Seen) != 0 || len(got.Addresses) != 2 || got.Matches[0].Source != "media.domains" {
		t.Fatalf("%+v", got)
	}
	for i, addr := range []string{"192.0.2.5", "2001:db8::5"} {
		d := got.DNS[i]
		if d.Status != "NOERROR" || len(d.Records) != 2 || d.Records[0].Type != "CNAME" || d.Records[0].Value != "edge.example.org" || d.Records[1].Type != []string{"A", "AAAA"}[i] || d.Records[1].TTL != 90 || d.Records[1].Value != addr {
			t.Fatalf("%+v", d)
		}
		check := got.Addresses[addr]
		if check == nil || len(check.Expected) != 1 || check.Expected[0].Rule != "media" || check.Expected[0].Kind != "answer" {
			t.Fatalf("%+v", check)
		}
	}
}

func TestDiagnosisIndependentFamilies(t *testing.T) {
	up, _ := lossyUpstream(t, func(query []byte, _ int) [][]byte {
		msg, _ := Decode(query)
		if msg.Question.Type == 1 {
			return [][]byte{answerFor(query)}
		}
		return [][]byte{Servfail(query)}
	})
	c := &Controller{config: &Config{}}
	g := NewGate(c, up)
	defer g.Shutdown()
	got := c.liveDiagnosis("example.org", g)
	if len(got.DNS[0].Records) != 1 || got.DNS[1].Status != "SERVFAIL" || len(got.Addresses) != 1 {
		t.Fatalf("%+v", got)
	}
}
