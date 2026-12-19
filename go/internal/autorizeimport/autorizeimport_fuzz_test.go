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
// in the benchmanifest vocabulary, and rendered
// output re-imports to the same labels. Anything else
// must be an error, never a panic or a guess.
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
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("case_id,verdict\ncase-1,Bypassed!\ncase-2,Is enforced??\n"))
	f.Add([]byte(`{"case-1":"Bypassed!","case-2":"Is enforced!"}`))
	f.Add([]byte(`[{"case_id":"case-1","verdict":"Not bypassed"}]`))
	f.Add([]byte(`{"verdicts":[{"case_id":"case-1","verdict":"Is Enforced???"}]}`))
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
