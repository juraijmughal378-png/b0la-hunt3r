package sarif

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildSignalLogLevelsAndRules(t *testing.T) {
	log := BuildSignalLog([]SignalInput{
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin/users",
			Detail: "served both identities", Remediation: "role-check in middleware", Loud: true},
		{Module: "safetypolicy", Verdict: "unsafe_write_no_idempotency", Subject: "POST /items",
			Detail: "no idempotency key", Loud: false},
	})
	if log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("bad log envelope: %+v", log)
	}
	run := log.Runs[0]
	if len(run.Results) != 2 || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("want 2 results/2 rules, got %d/%d", len(run.Results), len(run.Tool.Driver.Rules))
	}
	byRule := map[string]Result{}
	for _, r := range run.Results {
		byRule[r.RuleID] = r
		if r.Level == "error" {
			t.Fatalf("signals must never map to error: %+v", r)
		}
		if r.Fingerprints["b0la/v1"] == "" {
			t.Fatalf("missing fingerprint: %+v", r)
		}
	}
	loud := byRule["BOLA_SIGNAL_ADMINPATH_PRIVILEGED_ROUTE_OPEN"]
	if loud.Level != "warning" || !strings.Contains(loud.Message.Text, "Fix if confirmed:") {
		t.Fatalf("loud signal mapping wrong: %+v", loud)
	}
	quiet := byRule["BOLA_SIGNAL_SAFETYPOLICY_UNSAFE_WRITE_NO_IDEMPOTENCY"]
	if quiet.Level != "note" {
		t.Fatalf("non-loud signal must be note: %+v", quiet)
	}
}

func TestBuildSignalLogEmptyIsNotNull(t *testing.T) {
	data, err := BuildSignalLog(nil).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"results": []`) {
		t.Fatalf("empty results must render as []:\n%s", data)
	}
}

func TestBuildSignalLogDeterministic(t *testing.T) {
	inputs := []SignalInput{
		{Module: "graphql", Verdict: "cross_id_served", Subject: "query user", Detail: "d", Loud: true},
		{Module: "adminpath", Verdict: "privileged_route_open", Subject: "/admin", Detail: "d", Loud: true},
	}
	first, _ := BuildSignalLog(inputs).Marshal()
	for i := 0; i < 10; i++ {
		got, _ := BuildSignalLog(inputs).Marshal()
		if string(got) != string(first) {
			t.Fatal("signal log not deterministic")
		}
	}
}
