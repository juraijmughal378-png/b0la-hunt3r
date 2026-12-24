package evidence

// Pack report integrity honesty labels (2026-12-24):
// report.md/report.html parity with the SARIF
// packAuthenticity property and the client-report label.

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

var integrityWants = []string{
	"unsigned by default",
	"hash-chain integrity of the pack files only",
	"verify-pack",
	"detached Ed25519 signature",
	"out of band",
	"pack authenticity is not verified by this report",
	"attest",
	"not independently verified",
}

func checkIntegrityLabels(t *testing.T, name, md, html string) {
	t.Helper()
	for _, want := range integrityWants {
		if !strings.Contains(md, want) {
			t.Errorf("%s markdown missing %q", name, want)
		}
		if !strings.Contains(html, want) {
			t.Errorf("%s html missing %q", name, want)
		}
	}
	for _, banned := range []string{
		"signature verified",
		"authenticity is verified",
		"verify captures offline",
	} {
		if strings.Contains(md, banned) || strings.Contains(html, banned) {
			t.Errorf("%s report overclaims %q", name, banned)
		}
	}
}

func TestObjectReportIntegrityLabels(t *testing.T) {
	in, _ := confirmedInput(t)
	in.GeneratedAt = time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	in.RunTimestamps = []time.Time{
		time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC),
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	checkIntegrityLabels(t, "object", pack.Markdown, pack.HTML)
	for _, want := range []string{
		"2026-12-24T10:00:00Z", "2026-12-24T10:01:00Z",
		"## Pack integrity",
	} {
		if !strings.Contains(pack.Markdown, want) {
			t.Errorf("object markdown missing %q", want)
		}
	}
	if !strings.Contains(pack.HTML, "Pack integrity") ||
		!strings.Contains(pack.HTML, "2026-12-24T10:00:00Z") {
		t.Error("object html missing integrity section or run timestamps")
	}
	// Binding rule stays verbatim beside the verdict.
	if !strings.Contains(pack.Markdown, "(rule: "+in.Decision.Rule+")") {
		t.Error("object markdown lost verbatim binding rule")
	}
}

func TestObjectReportIntegrityLabelsNoTimestamps(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	// Integrity label is unconditional; timestamps are not invented.
	if !strings.Contains(pack.Markdown, "unsigned by default") ||
		!strings.Contains(pack.HTML, "unsigned by default") {
		t.Error("integrity label missing without timestamps")
	}
	if strings.Contains(pack.Markdown, "Run timestamps:") ||
		strings.Contains(pack.HTML, "Run timestamps") {
		t.Error("run timestamps invented when not recorded")
	}
}

func TestFunctionReportIntegrityLabels(t *testing.T) {
	private := "privileged-proof-value-20261224"
	d := oracle.Decision{
		Verdict: oracle.Confirmed, Rule: "function_privileged_proof",
		Class: oracle.ClassFunctionLevel, OwnerLabel: "admin", AccessedAs: "bob",
		Reportable: true, Reproductions: 2,
		Reason: "bob received the privileged proof value",
	}
	ex := func(label string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			URL: "http://127.0.0.1:8888/admin/users", Status: 200}
	}
	pack, err := Build(Input{
		Decision:    d,
		Baseline:    ex("admin"),
		First:       replay.Result{Exchange: ex("bob")},
		Second:      replay.Result{Exchange: ex("bob")},
		GeneratedAt: time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC),
		RunTimestamps: []time.Time{
			time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
			time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC),
		},
		Function: &FunctionEvidence{
			AdminLabel: "admin", LowLabel: "bob",
			ProofKind: "private_value", ProofHash: hashOf(private),
			Legs: []FunctionLeg{
				{Name: "Admin baseline", Identity: "admin", Method: "GET",
					URL: "http://127.0.0.1:8888/admin/users", Status: 200},
			},
			RedactValues: []string{private},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	checkIntegrityLabels(t, "function", pack.Markdown, pack.HTML)
	if !strings.Contains(pack.Markdown, "2026-12-24T10:01:00Z") {
		t.Error("function markdown missing run timestamps")
	}
	if strings.Contains(pack.Markdown, private) || strings.Contains(pack.HTML, private) {
		t.Error("private proof value leaked into report")
	}
}
