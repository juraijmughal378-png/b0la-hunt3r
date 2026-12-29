package packverify

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

// Review 2026-12-29 (lane U): VerifyDir scanned file
// *names* for raw canary markers but never artefact
// *contents*, so a sealed pack whose report.md (or
// replay.sh / report.html / report.sarif) carried the
// raw marker verified clean — a "verified" pack leaking
// the exact proof value the redaction attestation says
// is never stored. The marker is built at runtime; no
// secret-shaped literal is committed.
func TestReview20261229RawMarkerInArtefactContentRefused(t *testing.T) {
	hexBody := hex.EncodeToString([]byte("lane-u-marker-01"))
	marker := "b0la" + "-canary-" + hexBody
	encoded := base64.StdEncoding.EncodeToString([]byte(marker))
	cases := map[string]map[string][]byte{
		"report.md":    {ReportFile: []byte("# Finding\n\nproof: " + marker + "\n")},
		"replay.sh":    {ReplayFile: []byte("#!/bin/sh\n# " + marker + "\ncurl -sS http://127.0.0.1:8888/notes/42\n")},
		"report.html":  {"report.html": []byte("<html><body>" + marker + "</body></html>\n")},
		"report.sarif": {"report.sarif": []byte(`{"version":"2.1.0","runs":[],"note":"` + marker + `"}` + "\n")},
		"percent-encoded in report.md": {
			ReportFile: []byte("# Finding\n\nproof: b0la%2dcanary%2d" + hexBody + "\n"),
		},
		"base64-encoded in report.md": {
			ReportFile: []byte("# Finding\n\nproof: " + encoded + "\n"),
		},
	}
	for name, override := range cases {
		files := packFiles(t)
		for k, v := range override {
			files[k] = v
		}
		dir := writePackDir(t, files, true)
		res := VerifyDir(dir)
		if res.Valid {
			t.Errorf("%s: VerifyDir verified pack carrying a raw canary marker", name)
		}
		// The problem line must name the artefact without
		// echoing the marker itself.
		joined := strings.Join(res.Problems, "\n")
		if strings.Contains(joined, marker) || strings.Contains(joined, hexBody) {
			t.Errorf("%s: problems echo the raw marker: %v", name, res.Problems)
		}
		for k := range override {
			if !strings.Contains(joined, k) {
				t.Errorf("%s: %s not named in problems: %v", name, k, res.Problems)
			}
		}
		if problem := ArtefactContentProblem(ReportFile, files[ReportFile]); name == "report.md" && problem == "" {
			t.Errorf("ArtefactContentProblem cleared a marker-bearing report.md")
		}
	}
	// Positive controls: the pinned pack (marker only as
	// its SHA-256 hash in evidence-pack.json) and prose
	// mentioning canaries verify.
	dir := writePackDir(t, packFiles(t), true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("pinned pack refused: %+v", res)
	}
	files := packFiles(t)
	files[ReportFile] = []byte("# Finding\n\nThe canary marker is stored only as its SHA-256 hash.\n")
	dir = writePackDir(t, files, true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("canary-prose pack refused: %+v", res)
	}
}
