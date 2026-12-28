package packverify

import (
	"strings"
	"testing"
)

// Review 2026-12-28 (wave A, lane 3).

// Optional artefacts present but empty/whitespace: the
// required-artefact emptiness bar (lane B) never
// covered report.html/report.sarif, so a sealed pack
// carrying a placeholder HTML/SARIF report verified
// clean.
func TestReview20261228EmptyOptionalArtefactsRefused(t *testing.T) {
	for _, empty := range []string{"report.html", "report.sarif"} {
		files := packFiles(t)
		files[empty] = []byte("  \n\t\n")
		dir := writePackDir(t, files, true)
		res := VerifyDir(dir)
		if res.Valid {
			t.Errorf("VerifyDir verified pack with empty %s", empty)
		}
		found := false
		for _, p := range res.Problems {
			if strings.Contains(p, empty+" is empty") {
				found = true
			}
		}
		if !found {
			t.Errorf("empty %s not named in problems: %v", empty, res.Problems)
		}
	}
	// Positive control: real optional artefacts verify.
	files := packFiles(t)
	files["report.sarif"] = []byte(`{"version":"2.1.0"}` + "\n")
	dir := writePackDir(t, files, true)
	if res := VerifyDir(dir); !res.Valid {
		t.Fatalf("pack with real optional artefacts refused: %+v", res)
	}
}

// Credential assignments in disguise riding in a file
// name or manifest string: percent-encoded name
// letters, fullwidth name/separator, lookalike letters
// and HTML-entity separators echoed the value raw in
// problems, where the plain spelling is redacted.
func TestReview20261228EncodedSecretNamesNeverEchoed(t *testing.T) {
	secret := "hunter2value"
	names := []string{
		"pass%77ord=" + secret + ".txt",
		"password＝" + secret + ".txt",
		"ｐａｓｓｗｏｒｄ=" + secret + ".txt",
		"pаssword=" + secret + ".txt", // Cyrillic а
		"token&#61;" + secret + ".txt",
		"pass\u200bword=" + secret + ".txt",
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
	// A JSON-escaped credential assignment in the
	// manifest algorithm string echoes through the
	// algorithm problem line.
	bad := m
	bad.Algorithm = `pass\u0077ord=` + secret
	res := VerifyFiles(bad, map[string][]byte{"report.md": []byte("x")})
	if strings.Contains(strings.Join(res.Problems, "\n"), secret) {
		t.Errorf("algorithm echoed secret in problems: %v", res.Problems)
	}
	// Prose controls stay readable.
	res = VerifyFiles(m, map[string][]byte{
		"report.md": []byte("x"), "token_count=5.txt": []byte("y"),
	})
	if !strings.Contains(strings.Join(res.Problems, "\n"), "token_count") {
		t.Fatalf("prose name over-redacted: %v", res.Problems)
	}
}

// Canonically-equivalent names: a Hangul jamo sequence
// composes to the syllable spelling, so the two names
// are one file on a normalisation-insensitive
// filesystem — the same collision combining marks were
// refused for, reached through Lo jamo instead.
func TestReview20261228CanonicalEquivalenceNamesRefused(t *testing.T) {
	jamo := "\u1100\u1161.txt" // ᄀ + ᅡ, composes to 가
	syllable := "\uac00.txt"   // 가
	if _, err := BuildManifest(map[string][]byte{
		jamo: []byte("x"), syllable: []byte("y"),
	}); err == nil {
		t.Error("BuildManifest sealed canonically-equivalent jamo/syllable names")
	}
	if _, err := BuildManifest(map[string][]byte{
		jamo: []byte("x"),
	}); err == nil {
		t.Error("BuildManifest sealed a jamo-sequence name (use the composed spelling)")
	}
	// Positive control: the composed spelling seals.
	if _, err := BuildManifest(map[string][]byte{
		syllable: []byte("x"), "report.md": []byte("y"),
	}); err != nil {
		t.Fatalf("composed syllable name refused: %v", err)
	}
}
