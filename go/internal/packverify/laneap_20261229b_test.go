package packverify

import (
	"encoding/hex"
	"strings"
	"testing"
)

// Lane AP second pass (2026-12-29): encoding edges the
// duplicate-key scan did not cover — invalid UTF-8 and
// unpaired-surrogate escapes in the manifest and the
// SARIF log (Go's decoder silently rewrites both to
// U+FFFD while strict readers reject or keep them, so
// the same bytes name different text per reader), and a
// raw canary marker carried in UTF-16/32 text.
func TestLaneAP20261229bManifestEncodingRefused(t *testing.T) {
	good := `{"schema_version":1,"algorithm":"sha256","files":[],"chain_sha256":"` +
		strings.Repeat("a", 64) + `"}`
	if _, err := ParseManifest([]byte(good)); err != nil {
		t.Fatalf("clean manifest refused: %v", err)
	}
	for name, doc := range map[string][]byte{
		"invalid UTF-8 value": []byte(
			`{"schema_version":1,"algorithm":"sha256` + "\xff" +
				`","files":[],"chain_sha256":"` + strings.Repeat("a", 64) + `"}`),
		"unpaired surrogate": []byte(
			`{"schema_version":1,"algorithm":"sha256\ud800","files":[],"chain_sha256":"` +
				strings.Repeat("a", 64) + `"}`),
		"lone low surrogate key": []byte(
			`{"schema_version":1,"algorithm":"sha256","files":[],"chain_sha256":"` +
				strings.Repeat("a", 64) + `","x\udc00":1}`),
	} {
		if _, err := ParseManifest(doc); err == nil {
			t.Errorf("%s: manifest accepted", name)
		}
	}
	// A properly paired surrogate escape is one rune in
	// every reader and stays accepted where the shape
	// allows it (here: refused only as an unknown key,
	// never as an encoding error — so use a file name).
	paired := `{"schema_version":1,"algorithm":"sha256","files":[` +
		`{"name":"report-\ud83d\ude00.md","size":1,"sha256":"` +
		strings.Repeat("b", 64) + `"}],"chain_sha256":"` +
		strings.Repeat("a", 64) + `"}`
	if _, err := ParseManifest([]byte(paired)); err != nil &&
		strings.Contains(strings.ToLower(err.Error()), "surrogate") {
		t.Errorf("paired surrogate refused as encoding: %v", err)
	}
}

func TestLaneAP20261229bSarifEncodingAndUTF16Marker(t *testing.T) {
	for name, doc := range map[string][]byte{
		"sarif invalid UTF-8": []byte(
			`{"version":"2.1.0","runs":[],"note":"` + "\xff" + `"}`),
		"sarif unpaired surrogate": []byte(
			`{"version":"2.1.0","runs":[],"note":"\ud800"}`),
	} {
		if problem := ArtefactContentProblem("report.sarif", doc); problem == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	if problem := ArtefactContentProblem("report.sarif",
		[]byte(`{"version":"2.1.0","runs":[]}`)); problem != "" {
		t.Errorf("clean SARIF refused: %s", problem)
	}

	// The marker minted at runtime, carried as UTF-16LE,
	// UTF-16BE and UTF-32LE text: a reader opening the
	// artefact sees the raw marker plainly.
	hexBody := hex.EncodeToString([]byte("lane-ap-marker-01"))
	marker := "b0la" + "-canary-" + hexBody
	encode := func(width int, bigEndian bool) []byte {
		var out []byte
		for _, r := range marker {
			b := make([]byte, width)
			if bigEndian {
				b[width-1] = byte(r)
			} else {
				b[0] = byte(r)
			}
			out = append(out, b...)
		}
		return out
	}
	for name, data := range map[string][]byte{
		"utf16le": encode(2, false),
		"utf16be": encode(2, true),
		"utf32le": encode(4, false),
		"utf32be": encode(4, true),
	} {
		problem := ArtefactContentProblem("report.md", data)
		if problem == "" {
			t.Errorf("%s marker accepted", name)
		}
		if strings.Contains(problem, marker) ||
			strings.Contains(problem, hexBody) {
			t.Errorf("%s: problem echoes marker: %s", name, problem)
		}
	}
	// Positive control: ordinary UTF-16 prose with no
	// marker is not refused by the marker bar.
	prose := encode(2, false)
	for i := range prose {
		prose[i] = 0
	}
	copy(prose, []byte{'h', 0, 'i', 0})
	if problem := ArtefactContentProblem("report.md", prose); problem != "" {
		t.Errorf("utf16 prose refused: %s", problem)
	}
}
