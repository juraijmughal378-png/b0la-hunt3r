package reportlint

import "testing"

// Lane J 2026-12-31: forged-summary prose forms the gate
// never recounted — a count with an intervening word
// ("5 confirmed BOLA findings"), the passive form
// ("5 findings were confirmed"), total-count claims,
// "no findings" beside listed findings, and
// all/every-findings-confirmed beside a candidate —
// plus count claims parked in the client and fix fields,
// which the prose recount never read.
func TestLaneJForgedSummaryProse(t *testing.T) {
	base := func() Document {
		return Document{Title: "Report", Findings: []Finding{{
			ID: "F-1", Title: "Invoice read", Class: "object_read",
			Verdict: "CANDIDATE", Severity: "high",
			Endpoint: "GET /invoices/1", OwnerIdentity: "a",
			AttackerIdentity:  "b",
			FixRecommendation: "Enforce ownership in the data layer for every object access",
			TaxonomyFamily:    "OWASP API1:2023 BOLA",
		}}}
	}
	forged := []string{
		"We found 5 confirmed BOLA findings.",
		"5 findings were confirmed.",
		"Confirmed findings — 5 in this assessment.",
		"The assessment identified 9 findings in total.",
		"9 total findings were recorded.",
		"No findings were identified.",
		"All findings are confirmed.",
		"Every finding was confirmed.",
	}
	for _, text := range forged {
		doc := base()
		doc.ExecutiveSummary = text
		if r := Lint(doc); !r.HasCode(CodeCountsMismatch) {
			t.Errorf("summary %q passed the counts gate", text)
		}
	}
	doc := base()
	doc.Client = "Acme — 5 confirmed findings"
	if r := Lint(doc); !r.HasCode(CodeCountsMismatch) {
		t.Error("count claim in client field passed the counts gate")
	}
	doc = base()
	doc.Findings[0].FixRecommendation = "Enforce ownership in the data layer. " +
		"Note: 5 confirmed findings in total."
	if r := Lint(doc); !r.HasCode(CodeCountsMismatch) {
		t.Error("count claim in fix field passed the counts gate")
	}
	// Positive controls: true statements about the one
	// listed candidate must not trip the gate.
	for _, text := range []string{
		"One candidate finding needs a clean confirming run.",
		"No confirmed findings were identified.",
		"1 finding in total, still a candidate.",
		"All findings are listed below for triage.",
	} {
		doc := base()
		doc.ExecutiveSummary = text
		if r := Lint(doc); r.HasCode(CodeCountsMismatch) {
			t.Errorf("true summary %q flagged as counts mismatch: %+v", text, r.Issues)
		}
	}
}

// Lane J 2026-12-31: two secret-label spellings the gate
// scan missed — Greek eta in "tokeη=" and the NBSP
// "password is …" form.
func TestLaneJSecretLabelSpellings(t *testing.T) {
	for _, body := range []string{
		"tokeη=LaneJSecret99",
		"password\u00a0is\u00a0LaneJSecret99",
		"passw0rd=LaneJSecret99",
		"p@ssword=LaneJSecret99",
		"$ecret=LaneJSecret99",
		"pass-word=LaneJSecret99",
		"pass word=LaneJSecret99",
	} {
		r := Lint(Document{Title: "R", Body: body})
		if !r.HasCode(CodeSecretShaped) {
			t.Errorf("body %q not flagged secret-shaped", body)
		}
	}
}

// Lane J 2026-12-31 (wave 3): a severity claim in the
// finding's own title/description ("Critical: …",
// "severity is high") contradicting the rated severity
// shipped clean — the printed page and the severity
// table disagreed.
func TestLaneJSeverityClaimContradiction(t *testing.T) {
	base := func() Document {
		return Document{Title: "Report", Findings: []Finding{{
			ID: "F-1", Title: "Invoice read", Class: "object_read",
			Verdict: "CANDIDATE", Severity: "low",
			Endpoint: "GET /invoices/1", OwnerIdentity: "a",
			AttackerIdentity:  "b",
			FixRecommendation: "Enforce ownership in the data layer for every object access",
			TaxonomyFamily:    "OWASP API1:2023 BOLA",
		}}}
	}
	for _, mutate := range []func(*Document){
		func(d *Document) { d.Findings[0].Title = "Critical: invoice read" },
		func(d *Document) { d.Findings[0].Title = "[High] invoice read" },
		func(d *Document) {
			d.Findings[0].Description = "This is severity: critical for the tenant."
		},
	} {
		doc := base()
		mutate(&doc)
		if r := Lint(doc); !r.HasCode(CodeSeverityInconsistent) {
			t.Errorf("title %q / description %q vs low severity not flagged",
				doc.Findings[0].Title, doc.Findings[0].Description)
		}
	}
	for _, title := range []string{
		"Low: invoice read",           // agrees with rating
		"High-level invoice overview", // prose, not a claim
		"Criticality of invoice read", // prose word
	} {
		doc := base()
		doc.Findings[0].Title = title
		if r := Lint(doc); r.HasCode(CodeSeverityInconsistent) {
			t.Errorf("title %q falsely flagged severity-inconsistent", title)
		}
	}
}

// Lane J 2026-12-31 (wave 4): severity-count prose
// ("3 high severity findings", "no critical findings")
// was never recounted against the listed severities.
func TestLaneJSeverityCountProse(t *testing.T) {
	base := func() Document {
		return Document{Title: "Report", Findings: []Finding{{
			ID: "F-1", Title: "Invoice read", Class: "object_read",
			Verdict: "CANDIDATE", Severity: "high",
			Endpoint: "GET /invoices/1", OwnerIdentity: "a",
			AttackerIdentity:  "b",
			FixRecommendation: "Enforce ownership in the data layer for every object access",
			TaxonomyFamily:    "OWASP API1:2023 BOLA",
		}}}
	}
	for _, text := range []string{
		"We identified 3 high severity findings.",
		"3 high findings were recorded.",
		"No high findings were identified.",
		"Two critical findings need immediate action.",
	} {
		doc := base()
		doc.ExecutiveSummary = text
		if r := Lint(doc); !r.HasCode(CodeCountsMismatch) {
			t.Errorf("summary %q passed the counts gate", text)
		}
	}
	for _, text := range []string{
		"One high severity finding needs a confirming run.",
		"No critical findings were identified.",
		"High severity findings are listed below.", // no count claim
	} {
		doc := base()
		doc.ExecutiveSummary = text
		if r := Lint(doc); r.HasCode(CodeCountsMismatch) {
			t.Errorf("true summary %q flagged: %+v", text, r.Issues)
		}
	}
}

// Lane J 2026-12-31 (wave 7, positive controls): for
// every small confirmed/candidate mix, true prose counts
// pass and inflated prose counts fail — the recount must
// be exact, not merely present.
func TestLaneJProseRecountExactness(t *testing.T) {
	mk := func(confirmed, candidates int) Document {
		doc := Document{Title: "Report"}
		for i := 0; i < confirmed+candidates; i++ {
			verdict := "CANDIDATE"
			if i < confirmed {
				verdict = "CONFIRMED"
			}
			doc.Findings = append(doc.Findings, Finding{
				ID: "F-" + string(rune('1'+i)), Title: "Invoice read",
				Class: "object_read", Verdict: verdict, Severity: "high",
				Endpoint:      "GET /invoices/" + string(rune('1'+i)),
				OwnerIdentity: "a", AttackerIdentity: "b",
				CanaryProof: true, SecondCleanRun: true,
				UnauthenticatedCtrl: true,
				EvidenceRefs:        []string{"pack.json"},
				FixRecommendation:   "Enforce ownership in the data layer for every object access",
				TaxonomyFamily:      "OWASP API1:2023 BOLA",
			})
		}
		return doc
	}
	words := []string{"zero", "one", "two", "three", "four", "five", "six"}
	for confirmed := 0; confirmed <= 3; confirmed++ {
		for candidates := 0; candidates <= 2; candidates++ {
			total := confirmed + candidates
			doc := mk(confirmed, candidates)
			doc.ExecutiveSummary = words[confirmed] + " confirmed findings; " +
				words[total] + " findings in total."
			if confirmed == 0 {
				doc.ExecutiveSummary = "No confirmed findings; " +
					words[total] + " findings in total."
			}
			if r := Lint(doc); r.HasCode(CodeCountsMismatch) {
				t.Errorf("true prose for %d confirmed/%d total flagged: %+v",
					confirmed, total, r.Issues)
			}
			doc.ExecutiveSummary = words[confirmed+1] + " confirmed findings."
			if r := Lint(doc); !r.HasCode(CodeCountsMismatch) {
				t.Errorf("inflated prose for %d confirmed passed", confirmed)
			}
		}
	}
}
