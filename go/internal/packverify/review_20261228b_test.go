package packverify

import (
	"strings"
	"testing"
)

// Review 2026-12-28 second pass (wave AA).

// Garbage (non-empty) optional artefacts verified clean:
// the emptiness bar stopped placeholders, but "hello"
// sealed as report.html and "{}" as report.sarif still
// presented as real reports. The pinned minimal shapes
// (<html></html>, {"version":"2.1.0"}) stay valid.
func TestReview20261228bGarbageOptionalArtefactsRefused(t *testing.T) {
	for name, garbage := range map[string]map[string][]byte{
		"html-prose":  {"report.html": []byte("hello, not a report\n")},
		"html-json":   {"report.html": []byte("{}\n")},
		"html-script": {"report.html": []byte("<script>alert(1)</script>\n")},
		"html-open":   {"report.html": []byte("<html><body>never closed\n")},
		"sarif-prose": {"report.sarif": []byte("hello, not sarif\n")},
		"sarif-empty": {"report.sarif": []byte("{}\n")},
		"sarif-array": {"report.sarif": []byte("[]\n")},
		"sarif-old":   {"report.sarif": []byte(`{"version":"1.0.0"}` + "\n")},
		"sarif-num":   {"report.sarif": []byte(`{"version":2.1}` + "\n")},
	} {
		files := packFiles(t)
		for k, v := range garbage {
			files[k] = v
		}
		dir := writePackDir(t, files, true)
		res := VerifyDir(dir)
		if res.Valid {
			t.Errorf("%s: VerifyDir verified garbage artefact", name)
		}
		for k := range garbage {
			found := false
			for _, p := range res.Problems {
				if strings.Contains(p, k) {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: %s not named in problems: %v", name, k, res.Problems)
			}
		}
	}
	// Positive controls: pinned minimal shapes and a
	// doctype document verify.
	files := packFiles(t)
	files["report.sarif"] = []byte(`{"version":"2.1.0"}` + "\n")
	dir := writePackDir(t, files, true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("pinned minimal shapes refused: %+v", res)
	}
	files = packFiles(t)
	files["report.html"] = []byte("<!DOCTYPE html>\n<html lang=\"en\"><body>x</body></html>\n")
	files["report.sarif"] = []byte(`{"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[]}` + "\n")
	dir = writePackDir(t, files, true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("genuine-shaped artefacts refused: %+v", res)
	}
}

// Double-encoded credential assignments in a file name
// echoed the value raw: the disguise view decoded one
// layer, so password%253D<value>.txt never folded to
// the assignment the sanitiser knows.
func TestReview20261228bDoubleEncodedSecretNamesNeverEchoed(t *testing.T) {
	secret := "hunter2-secret-value"
	names := []string{
		"password%253D" + secret + ".txt",
		"pass%2577ord=" + secret + ".txt",
		"password%25253D" + secret + ".txt",
		"password&#38;#61;" + secret + ".txt",
		"password&amp;#61;" + secret + ".txt",
		"password%26%2361%3B" + secret + ".txt",
		"password&#37;3D" + secret + ".txt",
		`password\u00253D` + secret + ".txt",
		"password%5Cu003D" + secret + ".txt",
		"Bearer%2520" + secret + ".txt",
	}
	m, err := BuildManifest(map[string][]byte{"report.md": []byte("x")})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		res := VerifyFiles(m, map[string][]byte{
			"report.md": []byte("x"), name: []byte("y"),
		})
		if res.Valid {
			t.Errorf("extra file %q verified", name)
		}
		if strings.Contains(strings.Join(res.Problems, "\n"), secret) {
			t.Errorf("name %q echoed secret in problems: %v", name, res.Problems)
		}
	}
	// Prose controls stay readable.
	res := VerifyFiles(m, map[string][]byte{
		"report.md": []byte("x"), "token_count=5.txt": []byte("y"),
	})
	if !strings.Contains(strings.Join(res.Problems, "\n"), "token_count") {
		t.Fatalf("prose name over-redacted: %v", res.Problems)
	}
}

// Spacing marks (Mc) were the combining-mark door left
// open: Mn/Me names are refused because an NFD name
// collides with its NFC twin, but a decomposed
// spacing-mark sequence (Oriya/Tamil/Malayalam vowel
// signs are Mc+Mc) NFC-composes to the single-Mc
// spelling, so both sealed while being one file on a
// normalisation-insensitive filesystem. A spacing mark
// with no base letter (leading, or after the dot)
// renders on a dotted circle and disguises the name.
func TestReview20261228bSpacingMarkNamesRefused(t *testing.T) {
	// Decomposed Mc+Mc vs composed Mc (Oriya ୋ).
	decomposed := "\u0b15\u0b47\u0b3e.txt" // କ + େ + ା
	composed := "\u0b15\u0b4b.txt"         // କ + ୋ
	if _, err := BuildManifest(map[string][]byte{
		decomposed: []byte("x"), composed: []byte("y"),
	}); err == nil {
		t.Error("BuildManifest sealed canonically-equivalent spacing-mark names")
	}
	if _, err := BuildManifest(map[string][]byte{
		decomposed: []byte("x"),
	}); err == nil {
		t.Error("BuildManifest sealed a decomposed spacing-mark name (use the composed spelling)")
	}
	// Tamil and Malayalam decomposed pairs too.
	for _, name := range []string{
		"\u0b95\u0bc6\u0bbe.txt", // க + ெ + ா -> கொ
		"\u0d15\u0d46\u0d3e.txt", // ക + െ + ാ -> കൊ
		"\u09ac\u09c7\u09be.txt", // ব + ে + া -> বো
	} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest sealed decomposed spacing-mark name %q", name)
		}
	}
	// Baseless spacing marks.
	for _, name := range []string{
		"\u093e.txt",       // leading ा
		"report.\u093emd",  // after the dot
		"report \u093e.md", // after a space
		"\u093e\u093e.txt", // marks only
	} {
		if _, err := BuildManifest(map[string][]byte{name: []byte("x")}); err == nil {
			t.Errorf("BuildManifest sealed baseless spacing-mark name %q", name)
		}
	}
	// Positive controls: a composed spacing mark on its
	// base letter is an ordinary Indic name and seals.
	for _, name := range []string{
		composed,
		"\u0915\u093e\u092e.md", // काम
		"report.md",
	} {
		if _, err := BuildManifest(map[string][]byte{
			name: []byte("x"), "report.md": []byte("y"),
		}); err != nil {
			t.Errorf("ordinary name %q refused: %v", name, err)
		}
	}
}
