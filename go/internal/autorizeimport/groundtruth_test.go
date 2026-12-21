package autorizeimport

// Ground-truth generation tests (2026-12-20):
// derivation from the sealed manifest, refusal of
// invalid/unsealed manifests, deterministic marshal
// round-trip, and the seal digest.

import (
	"bytes"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

func boolPtr(b bool) *bool { return &b }

func validManifest() benchmanifest.Manifest {
	mk := func(id, access string, vuln bool) benchmanifest.Case {
		return benchmanifest.Case{
			ID: id, Lab: "lab", Method: "GET",
			EndpointTemplate: "/x/" + id, ObjectRef: "obj-" + id,
			Owner: "alice", Attacker: "bob", AccessType: access,
			Vulnerable: boolPtr(vuln),
		}
	}
	return benchmanifest.Manifest{
		Version:      "corpus-skeleton-test",
		Protocol:     "protocol.md",
		ProtocolHash: strings.Repeat("a", 64),
		SealedAt:     "2026-12-20T00:00:00Z",
		// Deliberately unsorted: generation sorts.
		Cases: []benchmanifest.Case{
			mk("write-1", "write", true),
			mk("read-1", "read", true),
			mk("delete-1", "delete", false),
			mk("shared-1", "read", false),
			mk("func-1", "function-level", true),
		},
	}
}

func TestGroundTruthFromManifest(t *testing.T) {
	truth, err := GroundTruthFromManifest(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	want := []GroundTruth{
		{CaseID: "delete-1", Vulnerable: false, Class: "delete"},
		{CaseID: "func-1", Vulnerable: true, Class: "function-level"},
		{CaseID: "read-1", Vulnerable: true, Class: "read"},
		{CaseID: "shared-1", Vulnerable: false, Class: "read"},
		{CaseID: "write-1", Vulnerable: true, Class: "write"},
	}
	if len(truth) != len(want) {
		t.Fatalf("truth=%+v, want %+v", truth, want)
	}
	for i := range want {
		if truth[i] != want[i] {
			t.Errorf("truth[%d]=%+v, want %+v", i, truth[i], want[i])
		}
	}

	// Generated labels score directly, with the
	// access-type strata as classes.
	res := Result{Verdicts: []Verdict{
		{CaseID: "read-1", Label: Positive, Source: "Bypassed!"},
		{CaseID: "shared-1", Label: Positive, Source: "Bypassed!"}, // shared-data FP
		{CaseID: "delete-1", Label: Negative, Source: "Is enforced!"},
	}}
	s, err := ScoreVerdicts(res, truth)
	if err != nil {
		t.Fatal(err)
	}
	checkInvariants(t, s)
	if s.TP != 1 || s.FP != 1 || s.TN != 1 || s.MissingVulnerable != 2 {
		t.Errorf("confusion=%+v", s.Confusion)
	}
	classes := map[string]bool{}
	for _, cs := range s.ByClass {
		classes[cs.Class] = true
	}
	for _, class := range []string{"read", "write", "delete", "function-level"} {
		if !classes[class] {
			t.Errorf("per-class breakdown missing stratum %q: %+v", class, s.ByClass)
		}
	}
}

func TestGroundTruthFromManifestRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*benchmanifest.Manifest)
	}{
		{"unsealed", func(m *benchmanifest.Manifest) { m.SealedAt = "" }},
		{"sealed_at not RFC3339", func(m *benchmanifest.Manifest) { m.SealedAt = "yesterday" }},
		{"no protocol hash", func(m *benchmanifest.Manifest) { m.ProtocolHash = "" }},
		{"unlabelled case", func(m *benchmanifest.Manifest) { m.Cases[0].Vulnerable = nil }},
		{"unknown access type", func(m *benchmanifest.Manifest) { m.Cases[0].AccessType = "admin" }},
		{"duplicate case id", func(m *benchmanifest.Manifest) { m.Cases[1].ID = m.Cases[0].ID }},
		{"case-fold duplicate id", func(m *benchmanifest.Manifest) { m.Cases[1].ID = "WRITE-1" }},
		{"one-sided truth", func(m *benchmanifest.Manifest) {
			for i := range m.Cases {
				m.Cases[i].Vulnerable = boolPtr(true)
			}
		}},
		{"no cases", func(m *benchmanifest.Manifest) { m.Cases = nil }},
		{"owner equals attacker", func(m *benchmanifest.Manifest) { m.Cases[0].Attacker = "alice" }},
	}
	for _, tc := range cases {
		m := validManifest()
		tc.mutate(&m)
		truth, err := GroundTruthFromManifest(m)
		if err == nil {
			t.Errorf("%s: derived %+v, want refusal", tc.name, truth)
		}
		if truth != nil {
			t.Errorf("%s: truth returned alongside error: %+v", tc.name, truth)
		}
	}
}

func TestMarshalGroundTruthRoundTrip(t *testing.T) {
	truth, err := GroundTruthFromManifest(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Error("marshalled ground truth lacks trailing newline")
	}
	back, err := ParseGroundTruth(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseGroundTruth(MarshalGroundTruth): %v", err)
	}
	if len(back) != len(truth) {
		t.Fatalf("round trip len=%d, want %d", len(back), len(truth))
	}
	for i := range truth {
		if back[i] != truth[i] {
			t.Errorf("round trip [%d]=%+v, want %+v", i, back[i], truth[i])
		}
	}

	// Order-invariant bytes, and the caller's slice
	// is not mutated by sorting.
	reversed := append([]GroundTruth(nil), truth...)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	raw2, err := MarshalGroundTruth(reversed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Errorf("marshal not order-invariant:\n%s\nvs\n%s", raw, raw2)
	}
	if reversed[0].CaseID != "write-1" {
		t.Errorf("MarshalGroundTruth mutated caller slice: %+v", reversed)
	}

	// Invalid label sets refuse to marshal.
	for _, bad := range [][]GroundTruth{
		nil,
		{},
		{{CaseID: "a", Vulnerable: true}, {CaseID: "a", Vulnerable: false}},
		{{CaseID: "a b", Vulnerable: true}},
	} {
		if _, err := MarshalGroundTruth(bad); err == nil {
			t.Errorf("MarshalGroundTruth(%+v): no error", bad)
		}
		if _, err := SealGroundTruth(bad); err == nil {
			t.Errorf("SealGroundTruth(%+v): no error", bad)
		}
	}
}

func TestSealGroundTruth(t *testing.T) {
	truth, err := GroundTruthFromManifest(validManifest())
	if err != nil {
		t.Fatal(err)
	}
	seal, err := SealGroundTruth(truth)
	if err != nil {
		t.Fatal(err)
	}
	if len(seal) != 64 {
		t.Fatalf("seal=%q, want 64 hex chars", seal)
	}
	for _, r := range seal {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			t.Fatalf("seal %q is not lowercase hex", seal)
		}
	}

	// Reordering the same labels keeps the seal.
	reordered := append([]GroundTruth(nil), truth...)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	seal2, err := SealGroundTruth(reordered)
	if err != nil {
		t.Fatal(err)
	}
	if seal2 != seal {
		t.Errorf("seal changed on reorder: %s vs %s", seal, seal2)
	}

	// Any label edit, addition or class change breaks
	// it: post-seal truth edits are detectable.
	flipped := append([]GroundTruth(nil), truth...)
	flipped[0].Vulnerable = !flipped[0].Vulnerable
	reclassed := append([]GroundTruth(nil), truth...)
	reclassed[0].Class = "read"
	added := append(append([]GroundTruth(nil), truth...),
		GroundTruth{CaseID: "extra-1", Vulnerable: false, Class: "read"})
	for name, mutated := range map[string][]GroundTruth{
		"flipped label": flipped,
		"reclassed":     reclassed,
		"added case":    added,
		"removed case":  truth[1:],
	} {
		got, err := SealGroundTruth(mutated)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got == seal {
			t.Errorf("%s: seal unchanged after truth edit", name)
		}
	}
}
