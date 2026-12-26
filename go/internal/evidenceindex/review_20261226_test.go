package evidenceindex

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review 2026-12-26 probes.

func TestReview20261226DisguisedVerdictRuleHomoglyphs(t *testing.T) {
	for _, tc := range []struct{ verdict, rule string }{
		{"\u0441onfirmed", "access_refused"}, // Cyrillic с
		{"c\u043enfirmed", "access_refused"}, // Cyrillic о
		{"𝐜onfirmed", "access_refused"},      // math bold c
		{"confirmed", "\U0001d41a\U0001d41c\U0001d41c\U0001d41e\U0001d42c\U0001d42c_\U0001d42b\U0001d41e\U0001d41f\U0001d42e\U0001d42c\U0001d41e\U0001d41d"}, // math bold access_refused
		{"\u24d2onfirmed", "access_refused"}, // circled c
		{"confirmed!", "access_refused"},
	} {
		md := Markdown([]Entry{{
			Dir: "p", Verdict: tc.verdict, Rule: tc.rule, Valid: true,
		}})
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("verdict %q rule %q rendered valid:\n%s",
				tc.verdict, tc.rule, md)
		}
	}
	for _, tc := range []struct{ verdict, rule string }{
		{"confirmed", "canary_marker_match"},
		{"refused", "access_refused"},
		{"inconclusive", "access_refused"},
	} {
		md := Markdown([]Entry{{
			Dir: "p", Verdict: tc.verdict, Rule: tc.rule, Valid: true,
		}})
		if !strings.Contains(md, "- Valid: 1") {
			t.Errorf("agreeing verdict %q rule %q demoted:\n%s",
				tc.verdict, tc.rule, md)
		}
	}
}

func TestReview20261226SecretShapesRedacted(t *testing.T) {
	secret := "hunter2value"
	titles := []string{
		"password2=" + secret,
		"myPassword=" + secret,
		"dbPassword=" + secret,
		"oauthToken=" + secret,
		"password." + secret,
		"password+" + secret,
		"ASIA" + "1234567890ABCDEF",
		"hf_" + secret + secret,
		"GOCSPX-" + secret + secret,
		"ya29." + secret + secret,
		"https://hooks.slack.com/services/T00000000/B00000000/" + secret + secret,
	}
	for _, title := range titles {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if strings.Contains(md, secret) ||
			strings.Contains(md, "1234567890ABCDEF") {
			t.Errorf("title %q leaked:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("title %q counted valid:\n%s", title, md)
		}
	}
	md := Markdown([]Entry{{Dir: "p", Valid: true,
		Title: "monkey=banana keyboard=us token_count=5"}})
	if !strings.Contains(md, "- Valid: 1") {
		t.Fatalf("prose demoted:\n%s", md)
	}
}

func TestReview20261226CaseVariantManifestNotLegacy(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "pack")
	writePack(t, dir, validPack())
	// A renamed manifest is a tamper signal, not a legacy
	// pack: it must not index Valid with integrity merely
	// "not verified" like a pack that never had one.
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.JSON"),
		[]byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := Scan(root)
	if err != nil {
		t.Fatal(err)
	}
	e := entryFor(t, entries, dir)
	if e.Valid || !e.ManifestPresent || e.IntegrityVerified {
		t.Fatalf("case-variant manifest indexed as legacy valid: %+v", e)
	}
	// Case-variant signature inside a legacy pack is still
	// a signature file present (not verified).
	root2 := t.TempDir()
	dir2 := filepath.Join(root2, "pack")
	writePack(t, dir2, validPack())
	if err := os.WriteFile(filepath.Join(dir2, "Manifest.Sig.JSON"),
		[]byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err = Scan(root2)
	if err != nil {
		t.Fatal(err)
	}
	if e := entryFor(t, entries, dir2); !e.SignedFilePresent {
		t.Fatalf("case-variant signature not recorded present: %+v", e)
	}
	// Positive control: true legacy pack stays valid,
	// manifest absent.
	root3 := t.TempDir()
	dir3 := filepath.Join(root3, "pack")
	writePack(t, dir3, validPack())
	entries, err = Scan(root3)
	if err != nil {
		t.Fatal(err)
	}
	if e := entryFor(t, entries, dir3); !e.Valid || e.ManifestPresent {
		t.Fatalf("legacy pack demoted: %+v", e)
	}
}

func TestReview20261226ManualEntryImplausibleFields(t *testing.T) {
	for _, e := range []Entry{
		{Dir: "p", Valid: true, ReproductionRuns: 100001},
		{Dir: "p", Valid: true, ReproductionRuns: 2, RunTimestamps: 5},
		{Dir: "p", Valid: true, ReproductionRuns: 0, RunTimestamps: 2},
		{Dir: "p", Valid: true, Severity: "banana"},
		{Dir: "p", Valid: true, Severity: "criticaI"},
		{Dir: "p", Valid: true, Verdict: "banana", Rule: "access_refused"},
		{Dir: "p", Valid: true, GeneratedAt: "not-a-date"},
		{Dir: "p", Valid: true, GeneratedAt: "2026-12-24T10:05:00+05:00"},
	} {
		if md := Markdown([]Entry{e}); !strings.Contains(md, "- Valid: 0") {
			t.Errorf("manual entry %+v rendered valid:\n%s", e, md)
		}
	}
	md := Markdown([]Entry{{Dir: "p", Valid: true, Severity: "high",
		Verdict: "confirmed", Rule: "canary_marker_match",
		GeneratedAt:      "2026-12-24T10:05:00Z",
		ReproductionRuns: 3, RunTimestamps: 3}})
	if !strings.Contains(md, "- Valid: 1") {
		t.Fatalf("plausible manual entry demoted:\n%s", md)
	}
}

func TestReview20261226MarkerConfusableSpellings(t *testing.T) {
	hexBody := "0123456789abcdef0123456789abcdef"
	for _, title := range []string{
		"b0Ia-canary-" + hexBody,
		"b0la-\u03f2anary-" + hexBody,
		"\u042c0la-canary-" + hexBody,
		"b0la-canary-" + hexBody,
	} {
		md := Markdown([]Entry{{Dir: "p", Title: title, Valid: true}})
		if strings.Contains(md, hexBody) {
			t.Errorf("title %q leaked marker hex:\n%s", title, md)
		}
		if !strings.Contains(md, "- Valid: 0") {
			t.Errorf("title %q counted valid:\n%s", title, md)
		}
	}
}
