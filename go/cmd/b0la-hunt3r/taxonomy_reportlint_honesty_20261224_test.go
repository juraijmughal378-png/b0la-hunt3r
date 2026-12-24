package main

import (
	"strings"
	"testing"
)

// Lane BD 2026-12-24: taxonomy classification and report
// lint are labelling / shape gates over supplied JSON.
// Their outputs must say so on the face: neither confirms
// a finding nor verifies pack authenticity.

func TestTaxonomyHonestyNote(t *testing.T) {
	path := writeTaxonomyInput(t, taxonomyTwoFindings)
	code, out, _ := runTaxonomy(path)
	if code != 0 {
		t.Fatalf("exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"classification only",
		"does not confirm",
		"authenticity is not verified",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("text out missing %q:\n%s", want, out)
		}
	}
	code, out, _ = runTaxonomy(path, "--json")
	if code != 0 {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		`"classification_only": true`,
		`"authenticity_verified": false`,
		"does not confirm",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("json out missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, `"authenticity_verified": true`) {
		t.Fatalf("json overclaims:\n%s", out)
	}
}

func TestReportLintHonestyNoteAndRule(t *testing.T) {
	code, out, _ := runReportLintCmd(t, reportLintPassDoc)
	if code != 0 || !strings.Contains(out, "Report lint: PASS") {
		t.Fatalf("pass exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		"shape gate",
		"does not verify authenticity",
		"does not confirm",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("text out missing %q:\n%s", want, out)
		}
	}
	code, out, _ = runReportLintCmd(t, reportLintPassDoc, "--json")
	if code != 0 {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
	for _, want := range []string{
		`"authenticity_verified": false`,
		"does not verify authenticity",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("json out missing %q:\n%s", want, out)
		}
	}
	// A finding carrying a non-confirming oracle rule
	// beside CONFIRMED is a relabel: lint must fail it,
	// not reject the rule field as unknown.
	relabelled := strings.Replace(reportLintPassDoc,
		`"verdict": "CONFIRMED",`,
		`"verdict": "CONFIRMED", "rule": "graphql_binding_mismatch",`, 1)
	code, out, _ = runReportLintCmd(t, relabelled)
	if code != 1 || !strings.Contains(out, "non_confirming_rule_confirmed") {
		t.Fatalf("relabelled exit=%d out=%s", code, out)
	}
}
