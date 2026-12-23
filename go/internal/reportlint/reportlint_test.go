package reportlint

import (
	"reflect"
	"strings"
	"testing"
)

func intp(n int) *int { return &n }

func cleanFinding() Finding {
	return Finding{
		ID: "F-001", Title: "Cross-account invoice read",
		Class: "object_read", Verdict: "CONFIRMED", Severity: "high",
		Endpoint:         "/api/invoices/{id}",
		OwnerIdentity:    "user-a",
		AttackerIdentity: "user-b",
		CanaryProof:      true, SecondCleanRun: true, UnauthenticatedCtrl: true,
		EvidenceRefs:      []string{"evidence/F-001/pack.json"},
		FixRecommendation: "Scope the invoice lookup by the session owner and return 404 for non-owned objects.",
		TaxonomyFamily:    "OWASP API1:2023 Broken Object Level Authorization",
		Description:       "User B received user A's private invoice fields.",
	}
}

func cleanDoc() Document {
	return Document{
		Title:            "Access-control security assessment",
		Client:           "Example Co",
		ExecutiveSummary: "One confirmed broken object level authorization issue.",
		Summary: SummaryClaim{
			TotalFindings: intp(1), ConfirmedFindings: intp(1),
			BySeverity: map[string]int{"high": 1},
		},
		Findings: []Finding{cleanFinding()},
	}
}

func codes(r Result) []string {
	out := []string{}
	for _, is := range r.Issues {
		out = append(out, string(is.Severity)+":"+is.Code)
	}
	return out
}

func TestCleanReportPasses(t *testing.T) {
	r := Lint(cleanDoc())
	if !r.Pass() || len(r.Issues) != 0 {
		t.Fatalf("clean report must pass with no issues, got %+v", r.Issues)
	}
	if r.Summary != (Summary{Findings: 1}) {
		t.Fatalf("summary = %+v", r.Summary)
	}
}

func TestCleanMultiFindingAndNonConfirmedPass(t *testing.T) {
	doc := cleanDoc()
	second := cleanFinding()
	second.ID, second.Endpoint, second.Class, second.Severity = "F-002", "/api/orders/{id}", "object_write", "medium"
	third := cleanFinding()
	third.ID, third.Endpoint, third.Verdict, third.Severity = "F-003", "/api/profile/{id}", "NOT_CONFIRMED", "info"
	// Non-confirmed needs no proof elements.
	third.CanaryProof, third.SecondCleanRun, third.UnauthenticatedCtrl = false, false, false
	third.EvidenceRefs, third.FixRecommendation = nil, ""
	doc.Findings = append(doc.Findings, second, third)
	doc.Summary = SummaryClaim{TotalFindings: intp(3), ConfirmedFindings: intp(2),
		BySeverity: map[string]int{"high": 1, "medium": 1, "info": 1}}
	if r := Lint(doc); !r.Pass() || len(r.Issues) != 0 {
		t.Fatalf("got %+v", r.Issues)
	}
}

func TestConfirmedMissingProofElements(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Finding)
		code   string
	}{
		{"canary", func(f *Finding) { f.CanaryProof = false }, CodeMissingCanaryProof},
		{"second run", func(f *Finding) { f.SecondCleanRun = false }, CodeMissingSecondRun},
		{"unauth control", func(f *Finding) { f.UnauthenticatedCtrl = false }, CodeMissingUnauthControl},
		{"evidence nil", func(f *Finding) { f.EvidenceRefs = nil }, CodeMissingEvidenceRefs},
		{"evidence blank only", func(f *Finding) { f.EvidenceRefs = []string{"  "} }, CodeMissingEvidenceRefs},
		{"fix empty", func(f *Finding) { f.FixRecommendation = " " }, CodeMissingFix},
		{"owner missing", func(f *Finding) { f.OwnerIdentity = "" }, CodeMissingIdentities},
		{"attacker missing", func(f *Finding) { f.AttackerIdentity = "" }, CodeMissingIdentities},
		{"same identity", func(f *Finding) { f.AttackerIdentity = "USER-A" }, CodeSameIdentity},
		{"endpoint missing", func(f *Finding) { f.Endpoint = "" }, CodeMissingEndpoint},
		{"severity missing", func(f *Finding) { f.Severity = "" }, CodeUnknownSeverity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := cleanDoc()
			tc.mutate(&doc.Findings[0])
			r := Lint(doc)
			if r.Pass() || !r.HasCode(tc.code) {
				t.Fatalf("want error %s, got %v", tc.code, codes(r))
			}
			for _, is := range r.Issues {
				if is.Code == tc.code && is.Severity != SeverityError {
					t.Fatalf("%s must be error, got %s", tc.code, is.Severity)
				}
			}
		})
	}
}

func TestSharedByDesign(t *testing.T) {
	doc := cleanDoc()
	doc.Findings[0].SharedByDesign = true
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeSharedByDesign) {
		t.Fatalf("shared-by-design CONFIRMED without note must error, got %v", codes(r))
	}
	doc.Findings[0].AnalystDowngradeNote = "Analyst reviewed: tenant-shared by design, severity accepted by client."
	if r := Lint(doc); !r.Pass() || r.HasCode(CodeSharedByDesign) {
		t.Fatalf("downgrade note must clear it, got %v", codes(r))
	}
	// Non-confirmed shared-by-design is fine without a note.
	doc.Findings[0].AnalystDowngradeNote = ""
	doc.Findings[0].Verdict = "NOT_CONFIRMED"
	doc.Summary.ConfirmedFindings = intp(0)
	if r := Lint(doc); r.HasCode(CodeSharedByDesign) {
		t.Fatalf("non-confirmed must not raise shared-by-design, got %v", codes(r))
	}
}

func TestSeverityConsistencyWarnings(t *testing.T) {
	cases := []struct {
		name, class, action, severity string
		wantWarning                   bool
	}{
		{"delete info", "object_delete", "", "info", true},
		{"delete low", "object_delete", "", "low", true},
		{"delete medium", "object_delete", "", "medium", false},
		{"delete high", "object_delete", "", "high", false},
		{"write info", "object_write", "", "info", true},
		{"write low", "object_write", "", "low", false},
		{"function info", "function_level", "", "info", true},
		{"read info", "object_read", "", "info", false},
		{"action overrides class", "object_read", "delete", "info", true},
		{"state transition info", "state_transition", "", "info", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc := cleanDoc()
			f := &doc.Findings[0]
			f.Class, f.Action, f.Severity = tc.class, tc.action, tc.severity
			doc.Summary.BySeverity = map[string]int{tc.severity: 1}
			r := Lint(doc)
			if got := r.HasCode(CodeSeverityInconsistent); got != tc.wantWarning {
				t.Fatalf("warning=%v want %v (%v)", got, tc.wantWarning, codes(r))
			}
			if !r.Pass() {
				t.Fatalf("severity inconsistency is a warning, must still pass: %v", codes(r))
			}
		})
	}
	// Non-confirmed rated critical.
	doc := cleanDoc()
	doc.Findings[0].Verdict, doc.Findings[0].Severity = "CANDIDATE", "critical"
	doc.Summary.ConfirmedFindings = intp(0)
	doc.Summary.BySeverity = map[string]int{"critical": 1}
	if r := Lint(doc); !r.HasCode(CodeSeverityInconsistent) || !r.Pass() {
		t.Fatalf("candidate/critical must warn only, got %v", codes(r))
	}
}

func TestDuplicates(t *testing.T) {
	doc := cleanDoc()
	dup := cleanFinding() // same id, endpoint, class
	doc.Findings = append(doc.Findings, dup)
	doc.Summary = SummaryClaim{TotalFindings: intp(2), ConfirmedFindings: intp(2),
		BySeverity: map[string]int{"high": 2}}
	r := Lint(doc)
	if r.Pass() || !r.HasCode(CodeDuplicateFindingID) {
		t.Fatalf("duplicate id must error, got %v", codes(r))
	}
	if !r.HasCode(CodeDuplicateEndpoint) {
		t.Fatalf("duplicate endpoint+class must warn, got %v", codes(r))
	}
	// Same endpoint, different class: not a duplicate.
	doc.Findings[1].ID, doc.Findings[1].Class = "F-002", "object_write"
	if r := Lint(doc); len(r.Issues) != 0 {
		t.Fatalf("same endpoint different class is legitimate, got %v", codes(r))
	}
	// Trailing slash / query variants still duplicate.
	doc.Findings[1].Class = "object_read"
	doc.Findings[1].Endpoint = "/api/invoices/{id}/?debug=1"
	if r := Lint(doc); !r.HasCode(CodeDuplicateEndpoint) || !r.Pass() {
		t.Fatalf("normalised duplicate must warn only, got %v", codes(r))
	}
}

func TestEmptyReportAndCounts(t *testing.T) {
	// Empty but claiming findings.
	doc := Document{Title: "Report", Summary: SummaryClaim{TotalFindings: intp(3)}}
	if r := Lint(doc); r.Pass() || !r.HasCode(CodeEmptyReportClaims) {
		t.Fatalf("got %v", codes(r))
	}
	doc.Summary = SummaryClaim{BySeverity: map[string]int{"high": 2}}
	if r := Lint(doc); !r.HasCode(CodeEmptyReportClaims) {
		t.Fatalf("severity claim on empty report, got %v", codes(r))
	}
	// Genuinely empty: warning only.
	doc.Summary = SummaryClaim{}
	if r := Lint(doc); !r.Pass() || !r.HasCode(CodeNoFindings) {
		t.Fatalf("got %v", codes(r))
	}
	// Count mismatches: total, confirmed, by-severity, omitted severity.
	for name, mutate := range map[string]func(*Document){
		"total":     func(d *Document) { d.Summary.TotalFindings = intp(2) },
		"confirmed": func(d *Document) { d.Summary.ConfirmedFindings = intp(0) },
		"bySeverity value": func(d *Document) {
			d.Summary.BySeverity = map[string]int{"high": 2}
		},
		"bySeverity wrong bucket": func(d *Document) {
			d.Summary.BySeverity = map[string]int{"low": 1}
		},
		"bySeverity unknown": func(d *Document) {
			d.Summary.BySeverity = map[string]int{"severe": 1, "high": 1}
		},
		"negative total": func(d *Document) { d.Summary.TotalFindings = intp(-1) },
	} {
		t.Run(name, func(t *testing.T) {
			doc := cleanDoc()
			mutate(&doc)
			if r := Lint(doc); r.Pass() || !r.HasCode(CodeCountsMismatch) {
				t.Fatalf("want counts_mismatch error, got %v", codes(r))
			}
		})
	}
	// Unclaimed summary is not checked.
	doc = cleanDoc()
	doc.Summary = SummaryClaim{}
	if r := Lint(doc); len(r.Issues) != 0 {
		t.Fatalf("unclaimed counts must not be checked, got %v", codes(r))
	}
}

func TestPlaceholderText(t *testing.T) {
	for _, text := range []string{
		"TO" + "DO: write this section",
		"lorem " + "ipsum dolor sit amet",
		"Severity is TBD",
		"[insert screenshot]",
		"{{client_name}}",
		"FIXME before sending",
		"placeholder text",
	} {
		doc := cleanDoc()
		doc.Body = text
		if r := Lint(doc); r.Pass() || !r.HasCode(CodePlaceholderText) {
			t.Fatalf("%q must error, got %v", text, codes(r))
		}
	}
	// In a finding field, with location.
	doc := cleanDoc()
	doc.Findings[0].FixRecommendation = "TO" + "DO decide the fix with the client team later on."
	r := Lint(doc)
	found := false
	for _, is := range r.Issues {
		if is.Code == CodePlaceholderText && is.FindingID == "F-001" &&
			strings.Contains(is.Message, "findings[F-001].fix_recommendation") {
			found = true
		}
	}
	if !found {
		t.Fatalf("placeholder location missing, got %+v", r.Issues)
	}
	// Ordinary prose containing similar substrings passes.
	doc = cleanDoc()
	doc.Body = "The todolist endpoint and reviewed code were checked."
	if r := Lint(doc); r.HasCode(CodePlaceholderText) {
		t.Fatalf("substring false positive: %v", codes(r))
	}
}

func TestSecretShapedStringsRedacted(t *testing.T) {
	// Fixtures built by concatenation: no literal secret
	// shapes ship in source.
	secrets := map[string]string{
		"aws":         "AK" + "IA" + strings.Repeat("A1", 8),
		"github":      "gh" + "p_" + strings.Repeat("aB3", 12),
		"github_pat":  "github" + "_pat_" + strings.Repeat("x9_", 10),
		"bearer":      "Bear" + "er " + strings.Repeat("tok3n.", 4),
		"private_key": "-----BEGIN " + "RSA PRIVATE" + " KEY-----",
	}
	for name, secret := range secrets {
		t.Run(name, func(t *testing.T) {
			doc := cleanDoc()
			doc.Findings[0].Description = "captured header value: " + secret + " end"
			r := Lint(doc)
			if r.Pass() || !r.HasCode(CodeSecretShaped) {
				t.Fatalf("must error, got %v", codes(r))
			}
			for _, is := range r.Issues {
				if strings.Contains(is.Message, secret) ||
					strings.Contains(is.Message, strings.Repeat("aB3", 4)) {
					t.Fatalf("secret echoed in message: %q", is.Message)
				}
				if is.Code == CodeSecretShaped &&
					!strings.Contains(is.Message, "findings[F-001].description") {
					t.Fatalf("redacted location missing: %q", is.Message)
				}
			}
		})
	}
	// Document-level field too.
	doc := cleanDoc()
	doc.ExecutiveSummary = "key " + secrets["aws"]
	if r := Lint(doc); !r.HasCode(CodeSecretShaped) {
		t.Fatalf("summary secret must error, got %v", codes(r))
	}
	// The word bearer alone, and short tokens, are fine.
	doc = cleanDoc()
	doc.Body = "The bearer of the token was user B; Authorization header was redacted."
	if r := Lint(doc); r.HasCode(CodeSecretShaped) {
		t.Fatalf("false positive: %v", codes(r))
	}
}

func TestUnknownVerdictSeverityAndMissingIDTitle(t *testing.T) {
	doc := cleanDoc()
	doc.Title = " "
	doc.Findings[0].ID = ""
	doc.Findings[0].Verdict = "PROBABLY"
	doc.Findings[0].Severity = "severe"
	doc.Summary = SummaryClaim{}
	r := Lint(doc)
	for _, code := range []string{CodeMissingTitle, CodeMissingFindingID, CodeUnknownVerdict, CodeUnknownSeverity} {
		if !r.HasCode(code) {
			t.Fatalf("want %s, got %v", code, codes(r))
		}
	}
	if r.Pass() {
		t.Fatal("must not pass")
	}
	// Verdict/severity normalisation: case and separators.
	doc = cleanDoc()
	doc.Findings[0].Verdict, doc.Findings[0].Severity = "confirmed", "HIGH"
	if r := Lint(doc); len(r.Issues) != 0 {
		t.Fatalf("normalised values must pass, got %v", codes(r))
	}
}

func TestWarningsTaxonomyWeakFixBlankRefMalformed(t *testing.T) {
	doc := cleanDoc()
	f := &doc.Findings[0]
	f.TaxonomyFamily = ""
	f.FixRecommendation = "Fix authz." // present but weak (<20 chars)
	f.EvidenceRefs = []string{"evidence/F-001/pack.json", ""}
	f.Endpoint = "api/invoices"
	r := Lint(doc)
	// Lane G 2026-12-23: malformed endpoint on a CONFIRMED
	// finding is an error now (a missing one already was);
	// the other three stay warnings.
	if r.Pass() {
		t.Fatalf("malformed confirmed endpoint must block: %v", codes(r))
	}
	for _, code := range []string{CodeMissingTaxonomyFamily, CodeWeakFix, CodeBlankEvidenceRef, CodeMalformedEndpoint} {
		if !r.HasCode(code) {
			t.Fatalf("want issue %s, got %v", code, codes(r))
		}
	}
	if r.Summary.Warnings != 3 || r.Summary.Total != 4 || r.Summary.Errors != 1 {
		t.Fatalf("summary = %+v", r.Summary)
	}
}

func TestSortedDeterministicAndNoMutation(t *testing.T) {
	doc := cleanDoc()
	doc.Findings[0].CanaryProof = false
	doc.Findings[0].TaxonomyFamily = ""
	second := cleanFinding()
	second.ID, second.Endpoint, second.SecondCleanRun = "F-000", "/api/x/{id}", false
	doc.Findings = append(doc.Findings, second)
	doc.Summary = SummaryClaim{TotalFindings: intp(9)}
	before := cleanDoc()
	before.Findings[0].CanaryProof = false
	before.Findings[0].TaxonomyFamily = ""
	before.Findings = append(before.Findings, second)
	before.Summary = SummaryClaim{TotalFindings: intp(9)}

	r1, r2 := Lint(doc), Lint(doc)
	if !reflect.DeepEqual(r1, r2) {
		t.Fatal("lint must be deterministic")
	}
	if !reflect.DeepEqual(doc, before) {
		t.Fatal("input must not be mutated")
	}
	// Errors sort before warnings.
	seenWarning := false
	for _, is := range r1.Issues {
		if is.Severity == SeverityWarning {
			seenWarning = true
		}
		if seenWarning && is.Severity == SeverityError {
			t.Fatalf("errors must sort first: %v", codes(r1))
		}
	}
	if r1.Summary.Total != len(r1.Issues) ||
		r1.Summary.Errors+r1.Summary.Warnings != r1.Summary.Total {
		t.Fatalf("summary inconsistent: %+v", r1.Summary)
	}
}
