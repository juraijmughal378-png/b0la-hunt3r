package mlrank

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// Lane AZ 2026-12-30 wave7: lane Q residuals.
//
// keySet truncated bodies at 1MiB and then unmarshalled
// the truncated text, so any valid JSON body over 1MiB
// (a plain list endpoint) failed to parse and reported
// zero keys / zero private keys / zero overlap.
func TestLaneAZLargeBodyKeySet20261230(t *testing.T) {
	big := `{"email":"a@lab.test","pad":"` +
		strings.Repeat("a", 1<<20) + `","id":42}`
	if len(big) <= 1<<20 {
		t.Fatalf("fixture not over 1MiB: %d", len(big))
	}
	rows, err := Extract([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: big},
		{IdentityLabel: "bob", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: `{"email":"a@lab.test","pad":"x","id":42}`},
	}, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Fatalf("extract: rows=%d err=%v", len(rows), err)
	}
	idx := map[string]int{}
	for i, n := range FeatureNames {
		idx[n] = i
	}
	f := rows[0].Features
	if f[idx["owner_key_count"]] != 3 ||
		f[idx["private_keys_owner"]] != 1 ||
		f[idx["key_overlap_other"]] != 1 {
		t.Errorf("large body features: owner_key_count=%v private=%v overlap=%v, want 3/1/1",
			f[idx["owner_key_count"]], f[idx["private_keys_owner"]],
			f[idx["key_overlap_other"]])
	}
	if err := rows[0].Validate(); err != nil {
		t.Errorf("large body row invalid: %v", err)
	}
	// Controls: small body recounts the same; a large
	// invalid body still yields no keys, not partial ones.
	if got := keySet(`{"email":"a@lab.test","id":42}`); len(got) != 2 {
		t.Errorf("small body keys=%v, want 2 keys", got)
	}
	if got := keySet(big + "trailing"); len(got) != 0 {
		t.Errorf("large invalid body keys=%d, want 0", len(got))
	}
	// A flat key flood stays bounded inside schema range.
	var sb strings.Builder
	sb.WriteString("{")
	for i := 0; i < 5000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `"k%d":%d`, i, i)
	}
	sb.WriteString("}")
	if got := keySet(sb.String()); len(got) > 4097 {
		t.Errorf("key flood keys=%d, want <=4097", len(got))
	}
}

// Extract emitted path_depth=len(segments) uncapped, so
// a path with over 10000 segments produced a row its
// own Validate (schema cap 10000) rejected.
func TestLaneAZDeepPathDepth20261230(t *testing.T) {
	deep := "https://lab.test/" + strings.Repeat("a/", 10000) + "42"
	rows, err := Extract([]Exchange{
		{IdentityLabel: "alice", Method: "GET", URL: deep,
			Status: 200, ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(rows) != 1 {
		t.Fatalf("extract: rows=%d err=%v", len(rows), err)
	}
	depth := -1
	for i, n := range FeatureNames {
		if n == "path_depth" {
			depth = i
		}
	}
	if got := rows[0].Features[depth]; got != 10000 {
		t.Errorf("path_depth=%v, want schema cap 10000", got)
	}
	if err := rows[0].Validate(); err != nil {
		t.Errorf("deep path row invalid: %v", err)
	}
	// Control: ordinary depth recounts exactly.
	rows, err = Extract([]Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL:    "https://lab.test/api/users/42",
			Status: 200, ResponseBody: `{"id":42}`},
	}, "alice", "bob")
	if err != nil || len(rows) != 1 ||
		rows[0].Features[depth] != 3 {
		t.Errorf("control depth: rows=%v err=%v, want depth 3", rows, err)
	}
}

// Row.CSV sanitised label/source but printed non-finite
// features verbatim ("NaN", "+Inf"), which a dataset
// reader parses back as missing/poisoned values instead
// of failing loudly like {invalid-label}.
func TestLaneAZCSVNonFinite20261230(t *testing.T) {
	r := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelDefended, Source: "export"}
	r.Features[0] = math.NaN()
	r.Features[1] = math.Inf(1)
	r.Features[2] = math.Inf(-1)
	line := r.CSV()
	for _, bad := range []string{"NaN", "+Inf", "-Inf"} {
		if strings.Contains(line, bad) {
			t.Errorf("CSV contains %q: %q", bad, line)
		}
	}
	if n := strings.Count(line, "{invalid-feature}"); n != 3 {
		t.Errorf("invalid-feature markers=%d, want 3: %q", n, line)
	}
	if parts := strings.Split(line, ","); len(parts) != len(FeatureNames)+3 {
		t.Errorf("CSV columns=%d, want %d", len(parts), len(FeatureNames)+3)
	}
	if !strings.HasSuffix(line, ",defended,0,export") {
		t.Errorf("CSV suffix changed: %q", line)
	}
	// Controls: finite values render exactly as before,
	// and WriteCSV still refuses the non-finite row.
	ok := Row{Features: make([]float64, len(FeatureNames)),
		Label: LabelConfirmed, Source: "synthetic"}
	ok.Features[0] = 1
	ok.Features[13] = 0.5
	if line := ok.CSV(); !strings.HasPrefix(line, "1,0,0,") ||
		!strings.HasSuffix(line, ",confirmed,1,synthetic") {
		t.Errorf("control CSV changed: %q", line)
	}
	var sb strings.Builder
	if err := WriteCSV(&sb, []Row{r}); err == nil {
		t.Error("WriteCSV accepted NaN row")
	}
}
