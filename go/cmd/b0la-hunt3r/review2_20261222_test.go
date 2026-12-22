package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bolataxonomy"
)

// Regression tests for review item R4 (2026-12-22, second
// pass): the taxonomy command rejects unknown JSON fields,
// and its --json descriptor path echo is bounded with any
// query/fragment redacted.

func TestReview2TaxonomyUnknownFieldsRejected(t *testing.T) {
	base := `"method":"GET","path":"/api/documents/{id}",` +
		`"identifier_location":"path","action_kind":"read",` +
		`"privilege_direction":"horizontal"`
	for name, doc := range map[string]string{
		// The R4 case: a misspelled shared_by_design was
		// silently ignored and shared access classified
		// into a family.
		"misspelled_shared": `[{` + base + `,"shared_by_desing":true}]`,
		"camel_shared":      `[{` + base + `,"sharedByDesign":true}]`,
		"unknown_field":     `[{` + base + `,"notes":"should-not-echo"}]`,
		"unknown_wrapper":   `{"findings":[],"extra":1}`,
		"wrapped_unknown":   `{"findings":[{` + base + `,"shared_by_desing":true}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runTaxonomy(writeTaxonomyInput(t, doc))
			if code != 2 || out != "" || !strings.Contains(errOut, "ERROR:") ||
				strings.Contains(errOut, "should-not-echo") {
				t.Fatalf("exit=%d out=%q err=%q, want exit 2 without echo",
					code, out, errOut)
			}
		})
	}

	// Correctly spelled, shared-by-design still downgrades
	// instead of landing in a family.
	doc := `[{` + base + `,"shared_by_design":true}]`
	code, out, errOut := runTaxonomy(writeTaxonomyInput(t, doc), "--json")
	var view taxonomyView
	if code != 0 || errOut != "" || json.Unmarshal([]byte(out), &view) != nil {
		t.Fatalf("exit=%d err=%s out=%s", code, errOut, out)
	}
	if len(view.Classifications) != 1 ||
		!view.Classifications[0].Downgraded ||
		view.Classifications[0].Family != bolataxonomy.FamilyUnclassified ||
		view.Summary.SharedByDesign != 1 {
		t.Fatalf("shared-by-design not downgraded: %+v", view)
	}
}

func TestReview2TaxonomyJSONPathEchoBounded(t *testing.T) {
	longPath := "/" + strings.Repeat("a", 5000) + "?token=should-not-echo"
	doc := `[{"method":"GET","path":"` + longPath +
		`","identifier_location":"path","action_kind":"read","privilege_direction":"horizontal"},` +
		`{"method":"GET","path":"/api/documents/{id}?token=should-not-echo",` +
		`"identifier_location":"path","action_kind":"read","privilege_direction":"horizontal"},` +
		`{"method":"GET","path":"/api/documents/{id}",` +
		`"identifier_location":"path","action_kind":"read","privilege_direction":"horizontal"}]`
	code, out, errOut := runTaxonomy(writeTaxonomyInput(t, doc), "--json")
	if code != 0 || errOut != "" {
		t.Fatalf("exit=%d err=%s", code, errOut)
	}
	if strings.Contains(out, "should-not-echo") {
		t.Fatalf("json path echo carries the query token:\n%s", out)
	}
	if strings.Contains(out, strings.Repeat("a", 300)) {
		t.Fatal("json path echo is unbounded")
	}
	var view taxonomyView
	if json.Unmarshal([]byte(out), &view) != nil || len(view.Classifications) != 3 {
		t.Fatalf("json view unparsable: %s", out)
	}
	if got := view.Classifications[0].Descriptor.Path; len([]rune(got)) > taxonomyMaxPathEchoRunes+len("...?[redacted]") ||
		!strings.HasSuffix(got, "?[redacted]") {
		t.Fatalf("long path echo = %q", got)
	}
	if got := view.Classifications[1].Descriptor.Path; got != "/api/documents/{id}?[redacted]" {
		t.Fatalf("query path echo = %q", got)
	}
	// An ordinary route template echoes unchanged.
	if got := view.Classifications[2].Descriptor.Path; got != "/api/documents/{id}" {
		t.Fatalf("plain path echo = %q", got)
	}
}
