package reportlint

import (
	"fmt"
	"strings"
	"testing"
)

// benchDocument builds a realistic client report with n
// confirmed findings, complete proof elements and matching
// summary claims — the clean-delivery path.
func benchDocument(n int) Document {
	classes := []string{"object_read", "object_write", "object_delete", "function_level"}
	severities := []string{"critical", "high", "medium", "low"}
	resources := []string{"invoices", "orders", "documents", "projects", "payments", "tickets"}
	findings := make([]Finding, n)
	bySeverity := map[string]int{}
	for i := range findings {
		sev := severities[i%len(severities)]
		bySeverity[sev]++
		findings[i] = Finding{
			ID:                  fmt.Sprintf("F-%03d", i+1),
			Title:               fmt.Sprintf("Cross-account %s access", resources[i%len(resources)]),
			Class:               classes[i%len(classes)],
			Verdict:             "CONFIRMED",
			Severity:            sev,
			Endpoint:            fmt.Sprintf("/api/%s/{id}/%d", resources[i%len(resources)], i),
			OwnerIdentity:       "user-a",
			AttackerIdentity:    "user-b",
			CanaryProof:         true,
			SecondCleanRun:      true,
			UnauthenticatedCtrl: true,
			EvidenceRefs:        []string{fmt.Sprintf("evidence/F-%03d/pack.json", i+1), fmt.Sprintf("evidence/F-%03d/replay.log", i+1)},
			FixRecommendation:   "Scope the object lookup by the session owner and return 404 for non-owned objects, then add a negative authorization regression test.",
			TaxonomyFamily:      "OWASP API1:2023 Broken Object Level Authorization",
			Description:         "User B received user A's private object fields by replaying the request with user A's object identifier.",
		}
	}
	total, confirmed := n, n
	return Document{
		Title:            "Access-control security assessment",
		Client:           "Example Co",
		ExecutiveSummary: fmt.Sprintf("%d confirmed broken object level authorization issues were verified with canary proof and second clean runs.", n),
		Body:             strings.Repeat("Methodology: two provisioned test accounts, canary objects, cross-identity replay, deterministic confirmation. ", 20),
		Summary: SummaryClaim{
			TotalFindings:     &total,
			ConfirmedFindings: &confirmed,
			BySeverity:        bySeverity,
		},
		Findings: findings,
	}
}

var benchLintSink Result

func BenchmarkLint1Finding(b *testing.B) {
	doc := benchDocument(1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchLintSink = Lint(doc)
	}
}

func BenchmarkLint100FindingsClean(b *testing.B) {
	doc := benchDocument(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchLintSink = Lint(doc)
	}
}

func BenchmarkLint100FindingsWithIssues(b *testing.B) {
	doc := benchDocument(100)
	// Realistic dirty draft: a third of findings missing proof
	// elements or fix text, so issue construction and sorting
	// are exercised, not just the clean path.
	for i := range doc.Findings {
		switch i % 3 {
		case 0:
			doc.Findings[i].CanaryProof = false
			doc.Findings[i].EvidenceRefs = nil
		case 1:
			doc.Findings[i].FixRecommendation = "fix it"
			doc.Findings[i].Description = "TODO: write this up"
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchLintSink = Lint(doc)
	}
}
