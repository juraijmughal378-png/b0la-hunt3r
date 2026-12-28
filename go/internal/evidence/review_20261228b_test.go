package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Review 2026-12-28 second pass (wave AA): the disguise
// view decoded exactly one layer, so a credential
// assignment or private value encoded twice (or through
// two different layers) shipped verbatim — a reader who
// decodes again sees the plain assignment/value.
func TestReview20261228bDoubleEncodedDisguisesScrubbed(t *testing.T) {
	for name, shape := range map[string]string{
		"double-pct-sep":    "login password%253D" + review28Secret,
		"double-pct-name":   "login pass%2577ord=" + review28Secret,
		"triple-pct-sep":    "login password%25253D" + review28Secret,
		"double-entity-sep": "login password&#38;#61;" + review28Secret,
		"amp-entity-sep":    "login password&amp;#61;" + review28Secret,
		"pct-of-entity":     "login password%26%2361%3B" + review28Secret,
		"entity-of-pct":     "login password&#37;3D" + review28Secret,
		"uesc-of-pct":       `login password\u00253D` + review28Secret,
		"pct-of-uesc":       "login password%5Cu003D" + review28Secret,
		"double-pct-bearer": "header Bearer%2520" + review28Secret,
	} {
		in, _ := confirmedInput(t)
		in.Decision.Reason = shape
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, review28Secret) {
				t.Errorf("%s: double-encoded credential leaked into %s", name, art)
			}
		}
	}
	// Double-encoded spellings of the private proof value.
	for name, shape := range map[string]string{
		"double-pct-letter":  "%256f" + reviewPriv[1:],
		"double-entity":      "&#38;#111;" + reviewPriv[1:],
		"pct-of-entity":      "%26%23111%3B" + reviewPriv[1:],
		"entity-of-pct":      "&#37;6f" + reviewPriv[1:],
		"double-pct-hyphens": strings.ReplaceAll(reviewPriv, "-", "%252d"),
	} {
		in := reviewPrivateInput(t)
		in.Decision.Reason = "saw " + shape
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, shape) {
				t.Errorf("%s: double-encoded private value leaked into %s", name, art)
			}
		}
	}
	// Positive controls: ordinary percent prose and a
	// double-encoded benign word stay readable.
	in, _ := confirmedInput(t)
	in.Decision.Reason = "the password policy covers 100% of accounts; discount%2520code applied"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, "password policy") ||
		!strings.Contains(pack.Markdown, "discount%2520code") {
		t.Error("ordinary prose was scrubbed from the report")
	}
}

// Garbage (non-empty) optional artefacts: sealing bound
// "hello" as report.html/report.sarif into a pack whose
// verifier then presented it as a real HTML/SARIF
// report. The pinned minimal shapes (<html></html>,
// {"version":"2.1.0"}) stay sealable; content that is
// not even that shape is refused at seal time.
func TestReview20261228bSealRefusesGarbageArtefacts(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, files map[string][]byte) string {
		t.Helper()
		dir := t.TempDir()
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	genuine := map[string][]byte{
		packverify.PackFile:   pack.ContractJSON,
		packverify.ReportFile: []byte(pack.Markdown),
		packverify.ReplayFile: []byte(pack.ReplayScript),
		"report.html":         []byte(pack.HTML),
	}
	for name, garbage := range map[string]map[string][]byte{
		"html-prose":  {"report.html": []byte("hello, not a report\n")},
		"html-json":   {"report.html": []byte("{}\n")},
		"html-script": {"report.html": []byte("<script>alert(1)</script>\n")},
		"sarif-prose": {"report.sarif": []byte("hello, not sarif\n")},
		"sarif-empty": {"report.sarif": []byte("{}\n")},
		"sarif-array": {"report.sarif": []byte("[]\n")},
		"sarif-old":   {"report.sarif": []byte(`{"version":"1.0.0"}` + "\n")},
	} {
		files := map[string][]byte{}
		for k, v := range genuine {
			files[k] = v
		}
		for k, v := range garbage {
			files[k] = v
		}
		dir := write(t, files)
		if _, err := SealManifest(dir, false); err == nil {
			t.Errorf("%s: SealManifest sealed garbage artefact", name)
		}
		if _, err := os.Stat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
			t.Errorf("%s: refused seal left a manifest behind", name)
		}
	}
	// WritePack: garbage HTML is not a report either.
	blank := pack
	blank.HTML = "hello, not a report\n"
	if err := WritePack(filepath.Join(t.TempDir(), "garbage-html"), blank); err == nil {
		t.Error("WritePack sealed a garbage HTML report")
	}
	// Positive controls: the genuine pack and the pinned
	// minimal shapes seal and verify.
	dir := write(t, genuine)
	if _, err := SealManifest(dir, false); err != nil {
		t.Fatalf("genuine pack seal refused: %v", err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("genuine sealed pack refused: %+v", res)
	}
	minimal := map[string][]byte{}
	for k, v := range genuine {
		minimal[k] = v
	}
	minimal["report.html"] = []byte("<html></html>\n")
	minimal["report.sarif"] = []byte(`{"version":"2.1.0"}` + "\n")
	dir = write(t, minimal)
	if _, err := SealManifest(dir, false); err != nil {
		t.Fatalf("minimal pinned shapes seal refused: %v", err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("minimal pinned shapes refused: %+v", res)
	}
}
