package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	gate "vpp.local/vpp-egress-gate"
)

type diagnosisReport struct {
	gate.Diagnosis
	Routes            []adminRoute             `json:"routes,omitempty"`
	Default           *gate.DefaultRouteStatus `json:"default_route,omitempty"`
	LedgerUnavailable bool                     `json:"ledger_unavailable,omitempty"`
}

func (a *Admin) diagnose(target string) (diagnosisReport, error) {
	target = strings.TrimSpace(target)
	if len(target) == 0 || len(target) > 254 {
		return diagnosisReport{}, errors.New("请输入有效的域名或 IP 地址")
	}
	result, err := a.sys.diagnose(target)
	if err != nil {
		return diagnosisReport{}, errors.New("无法读取诊断结果，请检查 Gate 是否正在运行并支持命中诊断")
	}
	if result.Error != "" {
		return diagnosisReport{}, errors.New(result.Error)
	}
	report := diagnosisReport{Diagnosis: result}
	ip, err := netip.ParseAddr(result.Target)
	if err != nil {
		return report, nil
	}
	ledger, err := a.sys.ledger()
	if err != nil {
		report.LedgerUnavailable = true
		return report, nil
	}
	report.Default = ledger.Default
	// Keep the longest owned prefix separately for each FIB table.
	best := map[uint32]adminRoute{}
	for _, r := range ledger.Owned {
		prefix, err := netip.ParsePrefix(r.Prefix)
		if err != nil || !prefix.Contains(ip) {
			continue
		}
		if prev, ok := best[r.Table]; !ok || netip.MustParsePrefix(prev.Prefix).Bits() < prefix.Bits() {
			best[r.Table] = r
		}
	}
	for _, r := range best {
		report.Routes = append(report.Routes, r)
	}
	sort.Slice(report.Routes, func(i, j int) bool { return report.Routes[i].Table < report.Routes[j].Table })
	return report, nil
}

func (s *realAdminSystem) diagnose(target string) (gate.Diagnosis, error) {
	var result gate.Diagnosis
	path, err := s.stateSocket()
	if err != nil {
		return result, err
	}
	conn, err := net.DialTimeout("unix", path+".diagnose", adminLedgerTimeout)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err = json.NewEncoder(conn).Encode(target); err != nil {
		return result, err
	}
	err = json.NewDecoder(conn).Decode(&result)
	return result, err
}
