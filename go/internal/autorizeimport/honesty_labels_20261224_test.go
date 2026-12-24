package autorizeimport

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane AP (2026-12-24): a score must never read as a
// real Autorize result or as authenticated, in
// Markdown or JSON, even hand-built.
func TestBenchmarkScoreHonestyLabels20261224(t *testing.T) {
	s := BenchmarkScore{}
	md := s.Markdown()
	for _, want := range []string{
		"Labels only",
		"Autorize was not run by this tool",
		"operator-authored ground-truth labels",
		"not a signature and not authenticity",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown missing %q:\n%s", want, md)
		}
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["labels_only"] != true ||
		got["autorize_run_by_this_tool"] != false {
		t.Errorf("JSON honesty fields wrong: %s", raw)
	}
	prov, _ := got["ground_truth_provenance"].(string)
	if !strings.Contains(prov, "operator-authored") ||
		!strings.Contains(prov, "not a signature") {
		t.Errorf("JSON provenance wrong: %q", prov)
	}
}
