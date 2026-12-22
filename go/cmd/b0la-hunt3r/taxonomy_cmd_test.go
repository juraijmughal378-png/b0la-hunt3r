package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
)

// runTaxonomy calls cmdTaxonomy directly: main.go wiring
// is a separate step, so these tests must not depend on
// the subcommand being dispatched yet.
func runTaxonomy(argv ...string) (int, string, string) {
	var out, errBuf bytes.Buffer
	code := cmdTaxonomy(argv, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

func writeTaxonomyInput(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const taxonomyTwoFindings = `[
  {"method":"GET","path":"/api/documents/{id}","identifier_location":"path","action_kind":"read","privilege_direction":"horizontal"},
  {"method":"DELETE","path":"/api/documents/{id}","identifier_location":"path","action_kind":"delete","privilege_direction":"horizontal"}
]`

func TestTaxonomyCommandArray(t *testing.T) {
	path := writeTaxonomyInput(t, taxonomyTwoFindings)
	code, out, errOut := runTaxonomy(path)
	if code != 0 || errOut != "" {
		t.Fatalf("exit=%d err=%s out=%s", code, errOut, out)
	}
	for _, want := range []string{
		"BOLA taxonomy (2 findings)",
		bolataxonomy.FamilyDirectObject,
		bolataxonomy.FamilyActionLevel,
		bolataxonomy.SeverityMedium,
		bolataxonomy.SeverityHigh,
		"fix: ",
		"Summary: total=2 classified=2 unclassified=0 shared_by_design=0",
		"direct-object            1 (50.0%)",
		"action-level             1 (50.0%)",
		"unclassified             0 (0.0%)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("out missing %q:\n%s", want, out)
		}
	}
	// The fix text is the taxonomy's own recommendation,
	// not a paraphrase that can drift from it.
	fix, ok := bolataxonomy.FixFor(bolataxonomy.FamilyDirectObject)
	if !ok || !strings.Contains(out, fix) {
		t.Fatalf("out missing direct-object fix:\n%s", out)
	}
}

func TestTaxonomyCommandWrappedObject(t *testing.T) {
	path := writeTaxonomyInput(t, `{"findings":`+taxonomyTwoFindings+`}`)
	code, out, errOut := runTaxonomy(path)
	if code != 0 || errOut != "" ||
		!strings.Contains(out, "BOLA taxonomy (2 findings)") ||
		!strings.Contains(out, "total=2") {
		t.Fatalf("exit=%d err=%s out=%s", code, errOut, out)
	}
	// --json may precede the file argument.
	code, out, errOut = runTaxonomy("--json", path)
	if code != 0 || errOut != "" || !strings.Contains(out, `"total": 2`) {
		t.Fatalf("json-first exit=%d err=%s out=%s", code, errOut, out)
	}
}

func TestTaxonomyCommandEmpty(t *testing.T) {
	for _, contents := range []string{`[]`, `{"findings":[]}`} {
		path := writeTaxonomyInput(t, contents)
		code, out, errOut := runTaxonomy(path)
		if code != 0 || errOut != "" ||
			!strings.Contains(out, "BOLA taxonomy (0 findings)") ||
			!strings.Contains(out, "no findings") ||
			!strings.Contains(out, "total=0 classified=0 unclassified=0") ||
			!strings.Contains(out, "(0.0%)") {
			t.Fatalf("%s exit=%d err=%s out=%s", contents, code, errOut, out)
		}
		code, out, errOut = runTaxonomy(path, "--json")
		var view taxonomyView
		if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &view) != nil {
			t.Fatalf("%s json exit=%d err=%s out=%s", contents, code, errOut, out)
		}
		// Empty stays [] in JSON, never null.
		if view.Classifications == nil || len(view.Classifications) != 0 ||
			view.Summary.Total != 0 || len(view.Summary.Families) != len(bolataxonomy.Families()) {
			t.Fatalf("%s json view=%+v", contents, view)
		}
		if !strings.Contains(out, `"classifications": []`) {
			t.Fatalf("%s json classifications not []:\n%s", contents, out)
		}
	}
}

func TestTaxonomyCommandJSONShape(t *testing.T) {
	path := writeTaxonomyInput(t, taxonomyTwoFindings)
	code, out, errOut := runTaxonomy(path, "--json")
	var view taxonomyView
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &view) != nil {
		t.Fatalf("exit=%d err=%s out=%s", code, errOut, out)
	}
	if len(view.Classifications) != 2 ||
		view.Classifications[0].Family != bolataxonomy.FamilyDirectObject ||
		view.Classifications[0].SeverityHint != bolataxonomy.SeverityMedium ||
		view.Classifications[1].Family != bolataxonomy.FamilyActionLevel ||
		view.Classifications[1].SeverityHint != bolataxonomy.SeverityHigh ||
		view.Classifications[1].FixRecommendation == "" {
		t.Fatalf("classifications=%+v", view.Classifications)
	}
	if view.Summary.Total != 2 || view.Summary.Classified != 2 ||
		view.Summary.Unclassified != 0 {
		t.Fatalf("summary=%+v", view.Summary)
	}
	percents := 0.0
	for _, fc := range view.Summary.Families {
		percents += fc.Percent
	}
	if percents != 100.0 {
		t.Fatalf("percents sum=%v, want 100.0 (%+v)", percents, view.Summary.Families)
	}
	for _, key := range []string{`"classifications"`, `"summary"`,
		`"family"`, `"severity_hint"`, `"fix_recommendation"`,
		`"families"`, `"percent"`, `"shared_by_design"`} {
		if !strings.Contains(out, key) {
			t.Fatalf("json missing %s:\n%s", key, out)
		}
	}
}

func TestTaxonomyCommandInputErrors(t *testing.T) {
	// Malformed or wrongly-shaped input: exit 2, and the
	// file contents are never echoed to stderr.
	for _, contents := range []string{
		`[{"method":"GET","path":"should-not-echo"`, // truncated
		`not json should-not-echo`,
		``,
		`   `,
		`{"results":[]}`,
		`{"findings":null}`,
		`{"findings":"should-not-echo"}`,
		`42`,
		`"should-not-echo"`,
		`null`,
		`[] []`,
		`[42]`,
	} {
		path := writeTaxonomyInput(t, contents)
		code, out, errOut := runTaxonomy(path)
		if code != 2 || out != "" ||
			strings.Contains(errOut, "should-not-echo") ||
			!strings.Contains(errOut, "ERROR:") {
			t.Fatalf("input %q exit=%d out=%q err=%q", contents, code, out, errOut)
		}
	}
	// Missing file: exit 2, path not echoed.
	missing := filepath.Join(t.TempDir(), "should-not-echo.json")
	code, out, errOut := runTaxonomy(missing)
	if code != 2 || out != "" || strings.Contains(errOut, "should-not-echo") ||
		!strings.Contains(errOut, "ERROR:") {
		t.Fatalf("missing exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestTaxonomyCommandFlagHandling(t *testing.T) {
	path := writeTaxonomyInput(t, taxonomyTwoFindings)
	for _, argv := range [][]string{
		{},
		{"--json"},
		{path, "--bogus=should-not-echo"},
		{"--bogus", path},
		{"-json", path},
		{path, "--json", "--json"},
		{path, path},
		{path, "extra"},
	} {
		code, out, errOut := runTaxonomy(argv...)
		if code != 2 || out != "" ||
			strings.Contains(errOut, "should-not-echo") ||
			!strings.Contains(errOut, taxonomyUsage) {
			t.Fatalf("argv=%v exit=%d out=%q err=%q, want usage exit 2 without echo",
				argv, code, out, errOut)
		}
	}
}
