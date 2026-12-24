package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --taxonomy opt-in (2026-12-23): off by default, on in
// both formats, duplicate flag is a usage error, and the
// section never leaks the pack's query secret.

func TestClientReportTaxonomyFlag(t *testing.T) {
	dir := t.TempDir()
	pack := writePackFixture(t, dir, "pack.json")

	// Default: no taxonomy section.
	code, out, _ := runCLI("client-report", pack)
	if code != 0 || strings.Contains(out, "Finding taxonomy") {
		t.Fatalf("default exit=%d taxonomy present=%v", code,
			strings.Contains(out, "Finding taxonomy"))
	}

	// Markdown opt-in. The fixture is a horizontal read
	// whose pack records no identifier location, so it is
	// unclassified with the reason — never guessed.
	code, out, _ = runCLI("client-report", "--taxonomy", pack)
	if code != 0 {
		t.Fatalf("md --taxonomy exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"## Finding taxonomy (shape of the broken check)",
		"Confirmed findings classified: 0 of 1 confirmed supplied (1 unclassified)",
		"identifier location is empty",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("md missing %q", want)
		}
	}
	if strings.Contains(out, "(direct-object)") ||
		strings.Contains(out, "querysecret000") {
		t.Error("md guessed a family or leaked the query secret")
	}

	// HTML opt-in, to a file.
	htmlOut := filepath.Join(dir, "report.html")
	code, out, _ = runCLI("client-report", "--taxonomy",
		"--format", "html", "--out", htmlOut, pack)
	if code != 0 || !strings.Contains(out, "1 confirmed finding(s)") {
		t.Fatalf("html --taxonomy exit=%d out=%s", code, out)
	}
	raw, err := os.ReadFile(htmlOut)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`<h2 id="taxonomy-heading">Finding taxonomy (shape of the broken check)</h2>`,
		"Confirmed findings classified: 0 of 1 confirmed supplied (1 unclassified)",
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(string(raw), "querysecret000") {
		t.Error("html leaked the query secret")
	}

	// Duplicate flag and a value glued to the bool flag are
	// usage errors, never silently accepted.
	for _, argv := range [][]string{
		{"client-report", "--taxonomy", "--taxonomy", pack},
		{"client-report", "--taxonomy=yes", pack},
	} {
		if code, _, _ := runCLI(argv...); code != 2 {
			t.Errorf("%v exit=%d want 2", argv, code)
		}
	}
}
