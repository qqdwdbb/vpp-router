package gate

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"go.fd.io/govpp/binapi/ip"
	"go.fd.io/govpp/binapi/ip_types"
)

type DiagnosticRecord struct {
	Type  string `json:"type"`
	Owner string `json:"owner"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl"`
}

type FIBResult struct {
	Table     uint32 `json:"table"`
	Prefix    string `json:"prefix,omitempty"`
	Interface string `json:"interface,omitempty"`
	Via       string `json:"via,omitempty"`
	Status    string `json:"status,omitempty"`
}

// Resolve the two families independently. A slow resolver must not hold the
// configuration lock, and inspecting an answer must not install its routes.
func (c *Controller) liveDiagnosis(target string, g *Gate) Diagnosis {
	cfg := c.Config()
	out := c.diagnose(target, g.Upstream)
	if out.Error != "" {
		return out
	}
	if len(out.DNS) == 0 {
		out.lookupFIB(cfg)
		return out
	}
	var wg sync.WaitGroup
	replies := make([]Message, len(out.DNS))
	for i := range out.DNS {
		d := &out.DNS[i]
		if d.Suppressed {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := d.q
			query := encodeDNS(0, 0x0100, []parsedQ{{strings.Split(q.Name, "."), q.Type, q.Class}}, 0, 0, 0, nil)
			start := time.Now()
			_, reply, err := g.resolveUpstream(query, Message{Question: q}, d.up, d.mark, d.eager)
			d.Millis = time.Since(start).Milliseconds()
			if err != nil {
				d.Status = "上游查询失败 · " + err.Error()
				return
			}
			if code := reply.Flags & 15; code != 0 {
				d.Status = map[uint16]string{1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}[code]
				if d.Status == "" {
					d.Status = fmt.Sprintf("RCODE %d", code)
				}
				return
			}
			replies[i] = reply
			d.Status = "NOERROR"
		}()
	}
	wg.Wait()
	c.reloadLock.RLock()
	current, rules := c.loaded()
	if current != cfg {
		c.reloadLock.RUnlock()
		return Diagnosis{Error: "查询期间策略已更新，请重新查询"}
	}
	out.Addresses = map[string]*Diagnosis{}
	for i, reply := range replies {
		d := &out.DNS[i]
		if d.Status != "NOERROR" {
			continue
		}
		ttl := c.AnswerTTL(d.q)
		claims, _ := c.dnsRoutes(cfg, rules, reply.Records, d.q)
		hasAddress := false
		for _, r := range reply.Records {
			rec := DiagnosticRecord{Type: "CNAME", Owner: r.Owner, Value: r.Value, TTL: r.TTL}
			if ttl != nil {
				rec.TTL = min(rec.TTL, *ttl)
			}
			if addr, err := netip.ParseAddr(r.Value); err == nil {
				rec.Type = "A"
				if addr.Is6() {
					rec.Type = "AAAA"
				}
				if rec.Type == "A" && d.Family == 4 || rec.Type == "AAAA" && d.Family == 6 {
					hasAddress = true
				}
				// Bound the number of VPP lookups even for unusually large TCP answers.
				if _, ok := out.Addresses[r.Value]; !ok && len(out.Addresses) < 64 {
					check := c.diagnoseIP(cfg, addr, claims...)
					out.Addresses[r.Value] = &check
				}
			}
			d.Records = append(d.Records, rec)
		}
		if !hasAddress {
			d.Status = "NODATA"
		}
	}
	c.reloadLock.RUnlock()
	for _, check := range out.Addresses {
		check.lookupFIB(cfg)
	}
	return out
}

// Query individual destinations only. A full FIB dump can pause forwarding.
func (d *Diagnosis) lookupFIB(cfg *Config) {
	ipAddr, err := netip.ParseAddr(d.Target)
	if err != nil || cfg.APISocket == "" {
		return
	}
	prefix, err := ip_types.ParsePrefix(hostPrefix(ipAddr).String())
	if err != nil {
		return
	}
	tables := map[uint32]bool{0: true}
	for _, m := range d.Matches {
		tables[m.Table] = true
	}
	for table := range tables {
		err := (vppDefaultRouteAPI{cfg: cfg}).session(func(s *vppAPISession) error {
			reply := &ip.IPRouteLookupV2Reply{}
			if err := s.ch.SendRequest(&ip.IPRouteLookupV2{TableID: table, Prefix: prefix}).ReceiveReply(reply); err != nil {
				return err
			}
			base := FIBResult{Table: table, Prefix: reply.Route.Prefix.String()}
			for _, p := range reply.Route.Paths {
				row := base
				if path, ok := usablePath(p); ok {
					if path.Next.IsValid() {
						row.Via = path.Next.String()
					}
					for name, index := range s.ifaces {
						if index == path.SwIfIndex {
							row.Interface = name
							break
						}
					}
					if row.Interface == "" {
						row.Status = fmt.Sprintf("接口索引 %d", path.SwIfIndex)
					}
				} else {
					row.Status = strings.TrimPrefix(p.Type.String(), "FIB_API_PATH_TYPE_")
				}
				d.FIB = append(d.FIB, row)
			}
			if len(reply.Route.Paths) == 0 {
				base.Status = "无转发路径"
				d.FIB = append(d.FIB, base)
			}
			return nil
		})
		if err != nil {
			d.FIB = append(d.FIB, FIBResult{Table: table, Status: "未找到路由或 VPP 查询失败"})
		}
	}
	sort.SliceStable(d.FIB, func(i, j int) bool { return d.FIB[i].Table < d.FIB[j].Table })
}
