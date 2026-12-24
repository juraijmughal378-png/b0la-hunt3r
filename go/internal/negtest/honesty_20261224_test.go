package negtest

import (
	"encoding/json"
	"strings"
	"testing"
)

// Generated artefacts must carry the honesty labels on
// their face (2026-12-24): source pack authenticity not
// verified, shared/public exclusions, cleanup ownership.
// The phrases are checked after whitespace normalisation
// because comment rendering wraps lines.
func TestHonestyLabelsOnEveryArtefact(t *testing.T) {
	s := mustGenerate(t, sampleFindings(), Options{})
	workflow, err := GenerateWorkflow(sampleFindings(), WorkflowOptions{})
	if err != nil {
		t.Fatalf("GenerateWorkflow: %v", err)
	}
	artefacts := map[string]string{
		"go test":  s.GoTest,
		"shell":    s.ShellScript,
		"workflow": workflow,
	}
	want := []string{
		"source pack authenticity is not verified by this suite",
		"verify-pack (and --signature with an out-of-band public key)",
		"only confirmed, reportable, non-shared findings belong here",
		"Shared-by-design and public objects are excluded upstream",
		"does not create, restore or clean up seeded objects",
		"DELETE owner leg destroys it",
		"re-seed the owner objects and canary markers before every run",
	}
	for name, text := range artefacts {
		flat := strings.Join(strings.Fields(text), " ")
		// Comment prefixes interrupt wrapped lines.
		flat = strings.ReplaceAll(flat, "// ", "")
		flat = strings.ReplaceAll(flat, "# ", "")
		for _, phrase := range want {
			if !strings.Contains(flat, phrase) {
				t.Errorf("%s artefact missing honesty phrase %q", name, phrase)
			}
		}
		for _, overclaim := range []string{
			"authenticity is verified",
			"signature verified",
			"verified source pack",
		} {
			if strings.Contains(flat, overclaim) {
				t.Errorf("%s artefact overclaims %q", name, overclaim)
			}
		}
	}

	// Manifest carries the same notes as data.
	var m struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal([]byte(s.Manifest), &m); err != nil {
		t.Fatalf("manifest parse: %v", err)
	}
	if len(m.Notes) != len(honestyNotes) {
		t.Fatalf("manifest notes = %d, want %d", len(m.Notes), len(honestyNotes))
	}
	joined := strings.Join(m.Notes, " ")
	for _, phrase := range want {
		if !strings.Contains(joined, phrase) {
			t.Errorf("manifest notes missing %q", phrase)
		}
	}
}
