package evidenceindex

// Lane B (2026-12-25) adversarial review. Holes found:
// (1) verdict/rule contradiction checks judged the raw
// spelling while the renderer cleans it, so
// confirmed + "access\u200b_refused" (zero-width,
// fullwidth and combining-mark spellings, disguised
// verdicts, and the mirror refused +
// canary\u200b_marker_match) indexed and rendered
// Valid=yes. (2) signature=/sig=/auth=/key= assignments,
// signature-/auth- dash values, and rk/whsec/npm/SG
// token shapes indexed raw and valid (redaction drift
// from packverify). (3) Sealed integrity-verified and
// legacy manifest-less packs rendered identically
// (Valid=yes, no integrity column). (4) Negative
// reproduction counts rendered beside Valid=yes.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

func TestLaneBDisguisedVerdictRuleContradiction(t *testing.T) {
	for _, tc := range []struct{ verdict, rule string }{
		{"confirmed", "access\u200b_refused"},
		{"confirmed", "ａccess_refused"},
		{"confirmed", "access\u0301_refused"},
		{"confirmed\u200b", "access_refused"},
		{"ｃonfirmed", "access_refused"},
		{"refused", "canary\u200b_marker_match"},
		{"inconclusive", "canary_marker_match"},
	} {
		md := Markdown([]Entry{{
			Dir: "p", Verdict: tc.verdict, Rule: tc.rule, Valid: true,
		}})
		if !strings.Contains(md, "- Valid: 0") ||
			!strings.Contains(md, "- Invalid: 1") {
			t.Errorf("verdict %q rule %q rendered valid:\n%s",
				tc.verdict, tc.rule, md)
		}
	}
	// Agreeing pairs stay valid.
	for _, tc := range []struct{ verdict, rule string }{
		{"confirmed", "canary_marker_match"},
		{"refused", "access_refused"},
		{"confirmed", "canary hash in accessed response"},
	} {
		md := Markdown([]Entry{{
			Dir: "p", Verdict: tc.verdict, Rule: tc.rule, Valid: true,
		}})
		if !strings.Contains(md, "- Valid: 1") {
			t.Errorf("agreeing verdict %q rule %q demoted:\n%s",
				tc.verdict, tc.rule, md)
		}
	}
	// Scan path: the pack itself carries the disguise.
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	pack := validPack()
	pack.Oracle.Rule = "access\u200b_refused"
	writePack(t, dir, pack)
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if e.Valid {
		t.Fatalf("disguised non-confirming rule indexed valid: %+v", e)
	}
	problemsContain(t, e, "does not confirm a finding")
}

func TestLaneBSecretNamesAndTokenShapesRedacted(t *testing.T) {
	secret := "fake" + strings.Repeat("x", 20)
	titles := []string{
		"signature=" + secret,
		"sig=" + secret,
		"auth=" + secret,
		"key=" + secret,
		"signature-" + secret,
		"auth-" + secret,
		"rk_" + "live_" + secret,
		"whsec_" + secret,
		"npm_" + secret,
		"SG." + secret + "." + secret,
	}
	for _, title := range titles {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if strings.Contains(md, secret) {
			t.Errorf("title %q leaked into index:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("secret-bearing title %q counted valid:\n%s", title, md)
		}
	}
	// Prose stays readable and valid.
	md := Markdown([]Entry{{
		Dir: "p", Valid: true,
		Title: "monkey=banana keyboard=us token_count=5 key-rotation signature-verification",
	}})
	if !strings.Contains(md, "- Valid: 1") ||
		!strings.Contains(md, "monkey") {
		t.Fatalf("prose title demoted or redacted:\n%s", md)
	}
}

func laneBWriteSealedPack(t *testing.T, dir string) {
	t.Helper()
	writePack(t, dir, validPack())
	for name, data := range map[string]string{
		packverify.ReplayFile: "#!/bin/sh\ncurl -sS http://127.0.0.1:8888/notes/42\n",
		packverify.ReportFile: "# BOLA finding\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name),
			[]byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := packverify.BuildFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, packverify.ManifestFile),
		raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLaneBIntegrityColumnDistinguishesSealedAndLegacy(t *testing.T) {
	root := t.TempDir()
	sealed := filepath.Join(root, "sealed")
	laneBWriteSealedPack(t, sealed)
	legacy := filepath.Join(root, "legacy")
	writePack(t, legacy, validPack())

	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	se := entryFor(t, entries, sealed)
	if !se.Valid || !se.ManifestPresent || !se.IntegrityVerified {
		t.Fatalf("sealed pack entry wrong: %+v", se)
	}
	le := entryFor(t, entries, legacy)
	if !le.Valid || le.ManifestPresent || le.IntegrityVerified {
		t.Fatalf("legacy pack entry wrong: %+v", le)
	}
	md := Markdown(entries)
	if !strings.Contains(md, "manifest integrity verified") ||
		!strings.Contains(md, "no manifest present (integrity not verified)") {
		t.Fatalf("sealed/legacy render the same:\n%s", md)
	}

	// Tampering after sealing: present, not verified, invalid.
	if err := os.WriteFile(filepath.Join(sealed, packverify.ReportFile),
		[]byte("# edited\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err = Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	se = entryFor(t, entries, sealed)
	if se.Valid || !se.ManifestPresent || se.IntegrityVerified {
		t.Fatalf("tampered sealed pack entry wrong: %+v", se)
	}
	if md := Markdown(entries); !strings.Contains(md,
		"manifest present (integrity NOT verified)") {
		t.Fatalf("tampered pack not rendered unverified:\n%s", md)
	}

	// A signature file inside a sealed pack: presence is
	// recorded, but it is an uncovered extra (packverify
	// reserves the name), so the pack is invalid and
	// integrity is not verified — presence never upgrades.
	root2 := t.TempDir()
	inside := filepath.Join(root2, "pack")
	laneBWriteSealedPack(t, inside)
	writeSignatureFile(t, filepath.Join(inside, "manifest.sig.json"))
	entries, err = Scan(root2)
	if err != nil {
		t.Fatal(err)
	}
	ie := entryFor(t, entries, inside)
	if !ie.SignedFilePresent || ie.Valid || ie.IntegrityVerified ||
		!ie.ManifestPresent {
		t.Fatalf("inside-signature sealed pack entry wrong: %+v", ie)
	}
}

func TestLaneBNegativeCountsAndUnbackedIntegrityClaim(t *testing.T) {
	md := Markdown([]Entry{{
		Dir: "p", Valid: true, ReproductionRuns: -3, RunTimestamps: -1,
	}})
	if !strings.Contains(md, "- Valid: 0") ||
		!strings.Contains(md, "must not be negative") {
		t.Fatalf("negative counts rendered valid:\n%s", md)
	}
	md = Markdown([]Entry{{
		Dir: "p", Valid: true, IntegrityVerified: true,
	}})
	if strings.Contains(md, "manifest integrity verified") ||
		!strings.Contains(md, "- Valid: 0") {
		t.Fatalf("unbacked integrity claim rendered verified:\n%s", md)
	}
}
