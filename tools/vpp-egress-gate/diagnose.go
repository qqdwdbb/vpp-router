package gate

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Diagnosis describes the running policy without installing routes or renewing leases.
type Diagnosis struct {
	Addresses map[string]*Diagnosis `json:"addresses,omitempty"`
	FIB       []FIBResult           `json:"fib,omitempty"`
	Target    string                `json:"target"`
	Error     string                `json:"error,omitempty"`
	DNS       []DNSDecision         `json:"dns,omitempty"`
	Matches   []PolicyMatch         `json:"matches,omitempty"`
	Expected  []PolicyMatch         `json:"expected,omitempty"`
	Conflict  bool                  `json:"conflict,omitempty"`
	Excluded  bool                  `json:"excluded,omitempty"`
}

type DNSDecision struct {
	Records    []DiagnosticRecord `json:"records,omitempty"`
	Status     string             `json:"status,omitempty"`
	Millis     int64              `json:"ms"`
	up         Upstream
	mark       uint32
	eager      bool
	q          Question
	Family     int    `json:"family"`
	Suppressed bool   `json:"suppressed,omitempty"`
	Upstream   string `json:"upstream,omitempty"`
	DNSRule    string `json:"dns_rule,omitempty"`
	Rule       string `json:"rule,omitempty"`
}

type PolicyMatch struct {
	Source    string `json:"source,omitempty"`
	Lease     *int64 `json:"lease_seconds,omitempty"`
	Rule      string `json:"rule"`
	Kind      string `json:"kind"`
	Pattern   string `json:"pattern"`
	Interface string `json:"interface"`
	Table     uint32 `json:"table"`
	Via4      string `json:"via4,omitempty"`
	Via6      string `json:"via6,omitempty"`
	Pool4     string `json:"pool4,omitempty"`
	Pool6     string `json:"pool6,omitempty"`
}

func policyMatch(m Mapping, kind, pattern string) PolicyMatch {
	return PolicyMatch{Rule: m.Set, Kind: kind, Pattern: pattern, Interface: m.Interface, Table: m.FibTable,
		Via4: m.ViaFor(4), Via6: m.ViaFor(6), Pool4: m.FakeIPFor(4), Pool6: m.FakeIPFor(6)}
}

func (c *Controller) diagnose(target string, upstream Upstream) Diagnosis {
	target = strings.TrimSpace(target)
	ip, err := netip.ParseAddr(target)
	if err != nil {
		target = strings.ToLower(strings.TrimSuffix(target, "."))
		if strings.HasSuffix(target, ".") || checkDomain(target) != nil || strings.Trim(target, "0123456789.") == "" {
			return Diagnosis{Error: "请输入有效的域名、IPv4 或 IPv6 地址"}
		}
	} else if ip.Zone() != "" {
		return Diagnosis{Error: "请输入不带区域标识的 IP 地址"}
	}
	c.reloadLock.RLock()
	defer c.reloadLock.RUnlock()
	cfg, rules := c.loaded()
	if ip.IsValid() {
		return c.diagnoseIP(cfg, ip)
	}
	out := Diagnosis{Target: target}
	matched := c.matchingRules(rules, []string{target})
	for _, rule := range matched {
		for _, t := range rule.Targets {
			match := policyMatch(t.Mapping, rule.Match, rule.Pattern)
			match.Source = rule.Source
			out.Matches = append(out.Matches, match)
		}
	}
	for _, typ := range []uint16{1, 28} {
		q := Question{Name: target, Type: typ, Class: 1}
		d := DNSDecision{Family: queryFamily(q), Suppressed: c.SuppressAAAA(q)}
		if !d.Suppressed {
			up := upstream
			if r := c.dnsRule(cfg, rules, q); r != nil && r.Upstream != nil {
				up = *r.Upstream
				d.mark, d.eager = r.UpstreamMark, eagerUpstream(r.Upstream)
				d.DNSRule = r.Targets[0].Mapping.Set
			}
			d.up, d.q = up, q
			d.Upstream = net.JoinHostPort(up.Host, strconv.Itoa(up.Port))
			if r := familyRule(matched, d.Family); r != nil {
				for _, t := range r.Targets {
					if t.Mapping.ViaFor(d.Family) != "" {
						d.Rule = t.Mapping.Set
						break
					}
				}
			}
		}
		out.DNS = append(out.DNS, d)
	}
	return out
}

func (c *Controller) diagnoseIP(cfg *Config, ip netip.Addr, claims ...SeenKey) Diagnosis {
	host := hostPrefix(ip)
	out := Diagnosis{Target: ip.String(), Excluded: prefixExcluded(cfg, host)}
	leases := map[SeenKey]int64{}
	type evidence struct{ kind, pattern string }
	byKey := map[MappingKey][]evidence{}
	sets := map[MappingKey]map[string]struct{}{}
	add := func(key MappingKey, prefix, kind, pattern string) {
		if sets[key] == nil {
			sets[key] = map[string]struct{}{}
		}
		sets[key][prefix] = struct{}{}
		byKey[key] = append(byKey[key], evidence{kind, pattern})
	}
	for _, value := range staticPrefixIndex(cfg).Covering(host, 0) {
		pair := value.([2]any)
		key, prefix := pair[0].(MappingKey), pair[1].(string)
		kind := "range"
		if pool, ok := cfg.FakeIPPools[netip.MustParsePrefix(prefix)]; ok && pool.Mapping == key {
			kind = "pool"
		}
		add(key, prefix, kind, prefix)
	}
	// Seen stores the matching pattern, not necessarily the queried hostname.
	prefix := prefixString(host)
	c.cacheLock.Lock()
	now := time.Now().Unix()
	for key, ts := range c.Seen {
		if key.Prefix == prefix && (cfg.IdleSeconds == 0 || now-ts <= int64(cfg.IdleSeconds)) {
			pattern := key.Domain
			if key.Kind != 3 {
				pattern = ""
			}
			add(key.Mapping, prefix, "learned", pattern)
			leases[key] = ts
		}
	}
	c.cacheLock.Unlock()
	for _, key := range claims {
		if _, learned := leases[key]; !learned && key.Prefix == prefix {
			add(key.Mapping, prefix, "answer", key.Domain)
		}
	}
	// Reuse the reconciliation policy for overlapping ranges and DNS claims.
	// Only prefixes covering this IP can affect which path wins here.
	_, exclusions := exclusionIndex(cfg)
	desired, _, err := collectDesired(cfg.Mappings, sets, nil, exclusions, cfg.OverlapPolicy)
	out.Conflict = err != nil
	best := map[uint32]Route{}
	for _, r := range desired {
		prev, ok := best[r.Table]
		if n := r.PrefixNet(); n.Contains(ip) && (!ok || n.Bits() > prev.PrefixNet().Bits()) {
			best[r.Table] = r
		}
	}
	for _, m := range cfg.Mappings {
		hits := byKey[m.Key()]
		sort.Slice(hits, func(i, j int) bool {
			return hits[i].kind < hits[j].kind || hits[i].kind == hits[j].kind && hits[i].pattern < hits[j].pattern
		})
		for _, hit := range hits {
			match := policyMatch(m, hit.kind, hit.pattern)
			if hit.kind == "learned" && cfg.IdleSeconds > 0 {
				if ts, ok := leases[SeenKey{Kind: 3, Mapping: m.Key(), Domain: hit.pattern, Prefix: prefix}]; ok {
					left := ts + int64(cfg.IdleSeconds) - now
					match.Lease = &left
				}
			}
			out.Matches = append(out.Matches, match)
			if r, ok := best[m.FibTable]; ok && m.MatchesPath(r.Table, r.Via, r.Interface) {
				out.Expected = append(out.Expected, match)
				delete(best, m.FibTable)
			}
		}
	}
	return out
}

func startDiagnosisServer(cfg *Config, c *Controller, g *Gate, stop <-chan struct{}) error {
	return startControlServer(cfg, ".diagnose", stop, func(conn net.Conn) {
		conn.SetDeadline(time.Now().Add(14 * time.Second))
		var target string
		if json.NewDecoder(io.LimitReader(conn, 2048)).Decode(&target) == nil {
			json.NewEncoder(conn).Encode(c.liveDiagnosis(target, g))
		}
	})
}
