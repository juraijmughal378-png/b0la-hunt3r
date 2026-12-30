package reportlint

import "testing"

// Review 2026-12-30 (lane R): prose confirmed-count
// recount covered only the executive summary and body,
// and a count too large for int was skipped on the
// Atoi error. The same claim in the report title or a
// finding title/description — fields the gate already
// scans for secrets — shipped beside a one-finding
// list, as did a spelled-out or colon-form count.
func TestReview20261230ProseCountRecount(t *testing.T) {
	bad := map[string]func(*Document){
		"title": func(d *Document) {
			d.Title = "Assessment: 5 confirmed findings"
		},
		"finding title": func(d *Document) {
			d.Findings[0].Title = "5 confirmed findings: invoice read"
		},
		"finding description": func(d *Document) {
			d.Findings[0].Description = "One of 5 confirmed findings in this report."
		},
		"overflow digits": func(d *Document) {
			d.ExecutiveSummary = "99999999999999999999999 confirmed findings were identified."
		},
		"spelled out": func(d *Document) {
			d.ExecutiveSummary = "Five confirmed findings were identified."
		},
		"colon form": func(d *Document) {
			d.ExecutiveSummary = "Confirmed findings: 5 in total."
		},
	}
	for name, mut := range bad {
		d := cleanDoc()
		mut(&d)
		if r := Lint(d); r.Pass() || !r.HasCode(CodeCountsMismatch) {
			t.Errorf("%s: inflated prose count passed gate: %v", name, codes(r))
		}
	}
	// Positive controls: agreeing counts in every scanned
	// field, and prose that is not a count claim, stay clean.
	good := map[string]func(*Document){
		"agreeing title": func(d *Document) {
			d.Title = "Assessment: 1 confirmed finding"
		},
		"agreeing description": func(d *Document) {
			d.Findings[0].Description = "The 1 confirmed finding in this report."
		},
		"agreeing spelled out": func(d *Document) {
			d.ExecutiveSummary = "One confirmed finding was identified."
		},
		"agreeing colon form": func(d *Document) {
			d.ExecutiveSummary = "Confirmed findings: 1 in total."
		},
		"not a count claim": func(d *Document) {
			d.ExecutiveSummary = "Confirmed broken object level authorization in the invoice read."
		},
	}
	for name, mut := range good {
		d := cleanDoc()
		mut(&d)
		if r := Lint(d); !r.Pass() || len(r.Issues) != 0 {
			t.Errorf("%s: control flagged: %v", name, codes(r))
		}
	}
}

// Review 2026-12-30 (lane R): integrity-overclaim
// detection was a fixed phrase list on space-joined
// text, so "verified-signature", "signature: verified"
// and "signed & verified" shipped clean, while the
// honest label "unverified signature" errored because
// it contains the substring "verified signature".
func TestReview20261230IntegrityLabelSpellings(t *testing.T) {
	for _, label := range []string{
		"verified-signature", "signature: verified",
		"authenticity-verified", "signed & verified",
		"signature is now verified",
		"signature verification passed",
	} {
		d := cleanDoc()
		l := label
		d.Findings[0].IntegrityLabel = &l
		if r := Lint(d); r.Pass() || !r.HasCode(CodeAuthenticityOverclaim) {
			t.Errorf("label %q passed gate: %v", label, codes(r))
		}
	}
	for _, label := range []string{
		"unverified signature", "signature present, not verified",
		"signature not verified", "not signature verified",
		"authenticity not verified", "signature present",
	} {
		d := cleanDoc()
		l := label
		d.Findings[0].IntegrityLabel = &l
		if r := Lint(d); r.HasCode(CodeAuthenticityOverclaim) {
			t.Errorf("honest label %q flagged overclaim: %v", label, codes(r))
		}
	}
	if r := Lint(cleanDoc()); !r.Pass() || len(r.Issues) != 0 {
		t.Errorf("clean control broke: %v", codes(r))
	}
}
