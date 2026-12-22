package reportlint

import (
	"reflect"
	"strings"
	"testing"
)

// Added 2026-12-22 hardening wave: this package had no fuzz
// target. Arbitrary report text must never panic, issues must
// come back sorted (errors first, then code, finding id,
// message), summary counts must agree with the issue list,
// and a planted secret-shaped string must be flagged by
// redacted location only — never echoed into a message.
// Secret fixtures are built by concatenation only, so no
// credential-shaped literal ever lands in the repo.
func FuzzLint(f *testing.F) {
	f.Add("BOLA audit", "Acme", "One confirmed finding.", "Details.",
		"CONFIRMED", "high", "/api/documents/{id}", "alice", "bob",
		"object_read", "read", "Authorise the named object against the caller on every read.",
		"direct-object", "Cross-identity read confirmed.", uint8(0xff), 1, 1)
	f.Add("", "", "TODO: write summary", "{{client_name}}",
		"confirmed-ish", "severe", "documents/{id}", "alice", "ALICE",
		"object_delete", "delete", "fix it", "", "", uint8(0), 3, -1)
	f.Add("Report", "Client", "", "lorem ipsum dolor sit amet",
		"NOT_CONFIRMED", "critical", "https://api.example.test/x", "", "",
		"function_level", "", "", "", "[insert evidence]", uint8(0x0f), 0, 0)
	f.Add("\x00\xff", strings.Repeat("x", 500), "Bearer <redacted>", "ok",
		"CANDIDATE", "informational", "/", "a", "b",
		"cache_leak", "view", "short", "direct-object", "note", uint8(0x55), -5, 99)

	f.Fuzz(func(t *testing.T, title, client, execSummary, body,
		verdict, severity, endpoint, owner, attacker, class, action,
		fix, family, description string, flags uint8,
		claimTotal, claimConfirmed int) {

		// Planted secret-shaped fixtures (concatenation only).
		// They ride in the body, so the gate must flag them and
		// must not echo either value in any issue message.
		awsFixture := "AK" + "IA" + strings.Repeat("A1", 8)
		bearerFixture := "Bear" + "er " + strings.Repeat("tok3n.", 4)

		finding := Finding{
			ID:                   "F-1",
			Title:                title,
			Class:                class,
			Action:               action,
			Verdict:              verdict,
			Severity:             severity,
			Endpoint:             endpoint,
			OwnerIdentity:        owner,
			AttackerIdentity:     attacker,
			CanaryProof:          flags&1 != 0,
			SecondCleanRun:       flags&2 != 0,
			UnauthenticatedCtrl:  flags&4 != 0,
			EvidenceRefs:         []string{description, "", "evidence/pack-1.json"},
			FixRecommendation:    fix,
			TaxonomyFamily:       family,
			SharedByDesign:       flags&8 != 0,
			AnalystDowngradeNote: execSummary,
			Description:          description,
		}
		// A second finding reusing the id and endpoint, so the
		// duplicate rules run over the same arbitrary fields.
		dupe := finding
		dupe.EvidenceRefs = []string{endpoint}
		dupe.SharedByDesign = flags&16 != 0

		doc := Document{
			Title:            title,
			Client:           client,
			ExecutiveSummary: execSummary,
			Body:             body + "\n" + awsFixture + "\n" + bearerFixture,
			Summary: SummaryClaim{
				TotalFindings:     &claimTotal,
				ConfirmedFindings: &claimConfirmed,
				BySeverity:        map[string]int{severity: claimTotal, "high": claimConfirmed},
			},
			Findings: []Finding{finding, dupe},
		}
		// Snapshot for the not-mutated check (pointers/maps
		// deep-copied so an in-place write would show).
		totalCopy, confirmedCopy := claimTotal, claimConfirmed
		snapshot := doc
		snapshot.Summary.TotalFindings = &totalCopy
		snapshot.Summary.ConfirmedFindings = &confirmedCopy
		snapshot.Summary.BySeverity = map[string]int{severity: claimTotal, "high": claimConfirmed}
		snapshot.Findings = []Finding{finding, dupe}
		snapshot.Findings[0].EvidenceRefs = append([]string(nil), finding.EvidenceRefs...)
		snapshot.Findings[1].EvidenceRefs = append([]string(nil), dupe.EvidenceRefs...)

		res := Lint(doc)

		if !reflect.DeepEqual(doc, snapshot) {
			t.Fatalf("Lint mutated its input:\n%+v\n%+v", doc, snapshot)
		}
		if again := Lint(doc); !reflect.DeepEqual(res, again) {
			t.Fatalf("Lint not deterministic:\n%+v\n%+v", res, again)
		}

		// Sorted: errors before warnings, then code, finding
		// id, message — the documented Result order.
		rank := func(s IssueSeverity) int {
			if s == SeverityError {
				return 0
			}
			return 1
		}
		errors, warnings := 0, 0
		for i, is := range res.Issues {
			if is.Severity != SeverityError && is.Severity != SeverityWarning {
				t.Fatalf("issue %d severity %q outside the known set", i, is.Severity)
			}
			if is.Code == "" || is.Message == "" {
				t.Fatalf("issue %d has empty code/message: %+v", i, is)
			}
			if strings.Contains(is.Message, awsFixture) ||
				strings.Contains(is.Message, bearerFixture) {
				t.Fatalf("secret fixture echoed into issue message: %+v", is)
			}
			if is.Severity == SeverityError {
				errors++
			} else {
				warnings++
			}
			if i == 0 {
				continue
			}
			a, b := res.Issues[i-1], is
			less := rank(a.Severity) < rank(b.Severity) ||
				(rank(a.Severity) == rank(b.Severity) &&
					(a.Code < b.Code ||
						(a.Code == b.Code &&
							(a.FindingID < b.FindingID ||
								(a.FindingID == b.FindingID && a.Message <= b.Message)))))
			if !less {
				t.Fatalf("issues out of order at %d:\n%+v\n%+v", i, a, b)
			}
		}
		if res.Summary.Errors != errors || res.Summary.Warnings != warnings ||
			res.Summary.Total != len(res.Issues) ||
			res.Summary.Findings != len(doc.Findings) {
			t.Fatalf("summary %+v disagrees with %d errors / %d warnings / %d findings",
				res.Summary, errors, warnings, len(doc.Findings))
		}
		if res.Pass() != (errors == 0) {
			t.Fatalf("Pass()=%v with %d errors", res.Pass(), errors)
		}
		// The planted fixtures are in the body on every run,
		// so the secret gate must always fire (redacted).
		if !res.HasCode(CodeSecretShaped) {
			t.Fatalf("planted secret-shaped strings not flagged: %+v", res.Issues)
		}
	})
}
