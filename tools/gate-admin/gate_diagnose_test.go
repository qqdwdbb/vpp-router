package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	gate "vpp.local/vpp-egress-gate"
)

func (f *fakeAdminSystem) diagnose(target string) (gate.Diagnosis, error) {
	return gate.Diagnosis{Target: target}, nil
}

func TestDiagnosisHandler(t *testing.T) {
	f := newAdminFixture(t)
	f.sys.routes = []adminRoute{
		{Table: 0, Prefix: "10.0.0.0/8", Interface: "a"},
		{Table: 0, Prefix: "10.1.0.0/16", Interface: "b"},
		{Table: 1, Prefix: "10.0.0.0/8", Interface: "c"},
		{Table: 1, Prefix: "10.2.0.0/16", Interface: "d"},
	}
	query := func(target string) diagnosisReport {
		r := httptest.NewRequest("POST", "/gate/diagnose", strings.NewReader(`{"target":"`+target+`"}`))
		w := httptest.NewRecorder()
		f.admin.Handler().ServeHTTP(w, r)
		var got diagnosisReport
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Target != target {
			t.Fatal(w.Body.String())
		}
		return got
	}
	if got := query("10.1.2.3"); len(got.Routes) != 2 || got.Routes[0].Interface != "b" || got.Routes[1].Interface != "c" {
		t.Fatalf("%+v", got)
	}
	f.sys.routesErr = errors.New("unavailable")
	if !query("10.1.2.3").LedgerUnavailable || query("example.org").LedgerUnavailable {
		t.Fatal("wrong ledger availability")
	}
}
