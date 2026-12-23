package autorizeimport

import (
	"bytes"
	"sort"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

// Invariants for any input that parses: verdicts are
// sorted, unique (exact and case-folded), labels are
// in the benchmanifest vocabulary, rendered CSV and
// JSON re-import to the same case IDs/labels, and
// Counts/Map agree with the verdicts (wave 16C).
// Anything else must be an error, never a panic or a
// guess.
func checkResult(t *testing.T, res Result) {
	t.Helper()
	if len(res.Verdicts) == 0 {
		t.Fatal("empty result without error")
	}
	if !sort.SliceIsSorted(res.Verdicts, func(i, j int) bool {
		return res.Verdicts[i].CaseID < res.Verdicts[j].CaseID
	}) {
		t.Fatalf("verdicts not sorted: %+v", res.Verdicts)
	}
	seen := map[string]bool{}
	for _, v := range res.Verdicts {
		fold := strings.ToLower(v.CaseID)
		if seen[fold] {
			t.Fatalf("duplicate/folded case ID %q", v.CaseID)
		}
		seen[fold] = true
		switch v.Label {
		case Positive, Negative, Indeterminate:
		default:
			t.Fatalf("label %q outside vocabulary", v.Label)
		}
		if got, ok := benchmanifest.NormaliseLabel(v.Label); !ok || got != v.Label {
			t.Fatalf("benchmanifest rejects label %q", v.Label)
		}
		// Source must itself normalise to the label.
		label, _, err := NormaliseVerdict(v.Source)
		if err != nil || label != v.Label {
			t.Fatalf("source %q -> %q, %v; want %q", v.Source, label, err, v.Label)
		}
	}
	raw, err := res.CSV()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseCSV(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("rendered CSV does not re-import: %v\n%s", err, raw)
	}
	if len(again.Verdicts) != len(res.Verdicts) {
		t.Fatalf("round trip changed count: %d -> %d", len(res.Verdicts), len(again.Verdicts))
	}
	for i := range res.Verdicts {
		if again.Verdicts[i].CaseID != res.Verdicts[i].CaseID ||
			again.Verdicts[i].Label != res.Verdicts[i].Label {
			t.Fatalf("round trip changed verdict %d: %+v -> %+v", i, res.Verdicts[i], again.Verdicts[i])
		}
	}
	jraw, err := res.JSON()
	if err != nil {
		t.Fatal(err)
	}
	jagain, err := ParseJSON(bytes.NewReader(jraw))
	if err != nil {
		t.Fatalf("rendered JSON does not re-import: %v\n%s", err, jraw)
	}
	if len(jagain.Verdicts) != len(res.Verdicts) {
		t.Fatalf("JSON round trip changed count: %d -> %d", len(res.Verdicts), len(jagain.Verdicts))
	}
	for i := range res.Verdicts {
		if jagain.Verdicts[i].CaseID != res.Verdicts[i].CaseID ||
			jagain.Verdicts[i].Label != res.Verdicts[i].Label {
			t.Fatalf("JSON round trip changed verdict %d: %+v -> %+v", i, res.Verdicts[i], jagain.Verdicts[i])
		}
	}
	c := res.Counts()
	if c.Positive+c.Negative+c.Indeterminate+c.Unknown != len(res.Verdicts) || c.Unknown != 0 {
		t.Fatalf("counts %+v disagree with %d verdicts", c, len(res.Verdicts))
	}
	m := res.Map()
	if len(m) != len(res.Verdicts) {
		t.Fatalf("map has %d entries for %d verdicts", len(m), len(res.Verdicts))
	}
	for _, v := range res.Verdicts {
		if m[v.CaseID] != v.Label {
			t.Fatalf("map[%q] = %q, want %q", v.CaseID, m[v.CaseID], v.Label)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("case_id,verdict\ncase-1,Bypassed!\ncase-2,Is enforced??\n"))
	f.Add([]byte(`{"case-1":"Bypassed!","case-2":"Is enforced!"}`))
	f.Add([]byte(`[{"case_id":"case-1","verdict":"Not bypassed"}]`))
	f.Add([]byte(`{"verdicts":[{"case_id":"case-1","verdict":"Is Enforced???"}]}`))
	f.Add([]byte("case_id;verdict\ncase-1;Is enforced??\n"))
	f.Add([]byte("sep=;\ncase_id;verdict\ncase-1;Bypassed!\n"))
	f.Add([]byte("case_id\tverdict\rcase-1\tIs enforced??\r"))
	f.Add([]byte("case_id,note,verdict\r\ncase-1,\"\",Bypassed!\r\n"))
	f.Add([]byte("not a verdict file"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if res, err := Parse(bytes.NewReader(raw)); err == nil {
			checkResult(t, res)
		}
		if res, err := ParseCSV(bytes.NewReader(raw)); err == nil {
			checkResult(t, res)
		}
		if res, err := ParseJSON(bytes.NewReader(raw)); err == nil {
			checkResult(t, res)
		}
	})
}

func FuzzNormaliseVerdict(f *testing.F) {
	for _, seed := range []string{
		"Bypassed!", "Is enforced!", "Is enforced??",
		"Is Enforced???", "Not bypassed", "Bypassed?",
		"maybe bypassed", "", "unknown",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		label, canon, err := NormaliseVerdict(raw)
		if err != nil {
			if label != "" || canon != "" {
				t.Fatalf("error with non-empty result: %q %q %v", label, canon, err)
			}
			return
		}
		switch label {
		case Positive, Negative, Indeterminate:
		default:
			t.Fatalf("label %q outside vocabulary", label)
		}
		// Canonical form is a fixed point.
		label2, canon2, err := NormaliseVerdict(canon)
		if err != nil || label2 != label || canon2 != canon {
			t.Fatalf("canonical %q -> %q %q %v", canon, label2, canon2, err)
		}
	})
}

// FuzzParseGroundTruth feeds hostile label files to
// ParseGroundTruth. Invariants for anything that
// parses: non-empty, unique exact and case-folded IDs,
// canonical marshal round-trips to the same label set,
// and the seal verifies against its own digest (and
// only its own digest).
func FuzzParseGroundTruth(f *testing.F) {
	f.Add([]byte(`[{"case_id":"case-1","vulnerable":true,"class":"read-bola"},{"case_id":"case-2","vulnerable":false}]`))
	f.Add([]byte(`[{"case_id":"case-1","vulnerable":true},{"case_id":"CASE-1","vulnerable":false}]`))
	f.Add([]byte(`[{"case_id":"case-1"}]`))
	f.Add([]byte(`[{"case_id":"case-1","vulnerable":"yes"}]`))
	f.Add([]byte(`[{"case_id":"case-1","vulnerable":true,"token":"x"}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		truth, err := ParseGroundTruth(bytes.NewReader(raw))
		if err != nil {
			if truth != nil {
				t.Fatalf("error with non-nil truth: %+v", truth)
			}
			return
		}
		if len(truth) == 0 {
			t.Fatal("empty ground truth without error")
		}
		seen := map[string]bool{}
		for _, g := range truth {
			fold := strings.ToLower(g.CaseID)
			if seen[fold] {
				t.Fatalf("duplicate/folded case ID %q", g.CaseID)
			}
			seen[fold] = true
		}
		canonical, err := MarshalGroundTruth(truth)
		if err != nil {
			t.Fatalf("parsed truth does not marshal: %v", err)
		}
		again, err := ParseGroundTruth(bytes.NewReader(canonical))
		if err != nil {
			t.Fatalf("canonical truth does not re-parse: %v\n%s", err, canonical)
		}
		if len(again) != len(truth) {
			t.Fatalf("round trip changed count: %d -> %d", len(truth), len(again))
		}
		byID := map[string]GroundTruth{}
		for _, g := range truth {
			byID[g.CaseID] = g
		}
		for _, g := range again {
			if byID[g.CaseID] != g {
				t.Fatalf("round trip changed label %+v -> %+v", byID[g.CaseID], g)
			}
		}
		seal, err := SealGroundTruth(truth)
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyGroundTruthSeal(truth, seal); err != nil {
			t.Fatalf("own seal does not verify: %v", err)
		}
		if _, err := ParseAndVerifyGroundTruth(bytes.NewReader(canonical), seal); err != nil {
			t.Fatalf("parse-and-verify of canonical truth failed: %v", err)
		}
	})
}
