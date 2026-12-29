package packverify

import "testing"

// Lane V second pass (2026-12-29): duplicate JSON keys
// in the SARIF artefact — the version one reader sees
// must not be hidden by a later duplicate spelling.

func TestReview20261229bSarifDuplicateKeysRefused(t *testing.T) {
	bad := []string{
		`{"version":"9.9.9","version":"2.1.0","runs":[]}`,
		`{"version":"2.1.0","versio\u006e":"9.9.9","runs":[]}`,
		`{"version":"2.1.0","runs":[],"runs":[{"tool":{}}]}`,
		`{"version":"2.1.0","runs":[{"tool":{"driver":{}},"tool":{"driver":{}}}]}`,
		`{"$schema":123,"$schema":"https://example.test/sarif.json","version":"2.1.0","runs":[]}`,
	}
	for _, doc := range bad {
		if problem := ArtefactContentProblem("report.sarif", []byte(doc)); problem == "" {
			t.Errorf("duplicate-key SARIF accepted: %s", doc)
		}
	}
	// Positive controls: pinned minimal shape and a
	// realistic log still pass.
	for _, doc := range []string{
		`{"version":"2.1.0"}`,
		`{"$schema":"https://example.test/sarif.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"b0la"}}} ]}`,
	} {
		if problem := ArtefactContentProblem("report.sarif", []byte(doc)); problem != "" {
			t.Errorf("clean SARIF refused: %s (%s)", doc, problem)
		}
	}
}
