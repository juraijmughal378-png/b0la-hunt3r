package clientreport

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/matrixreport"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

var hashA = strings.Repeat("a", 64)
var hashB = strings.Repeat("b", 64)
var hashC = strings.Repeat("c", 64)

func fixturePack(title, severity, owasp, cwe, markerHash string) proofcontract.Pack {
	ex := func(role, identity, method string) proofcontract.Exchange {
		return proofcontract.Exchange{
			Role: role, Identity: identity, Method: method,
			URL:    "http://127.0.0.1:8888/identity/api/v2/vehicle/123/location",
			Status: 200, RequestSHA256: hashB, ResponseSHA256: hashC, Redacted: true,
		}
	}
	return proofcontract.Pack{
		SchemaVersion: proofcontract.SchemaVersion,
		Tool:          proofcontract.Tool{Name: "b0la-hunt3r", Version: "0.1.0"},
		Finding: proofcontract.Finding{
			Title: title, Severity: severity, OWASP: owasp, CWE: cwe,
		},
		Identities: proofcontract.Identities{Owner: "alice", AccessedAs: "bob"},
		Canary:     proofcontract.Canary{MarkerSHA256: markerHash},
		Exchanges: []proofcontract.Exchange{
			ex(proofcontract.RoleOwnerBaseline, "alice", "GET"),
			ex(proofcontract.RoleAccessed, "bob", "GET"),
			ex(proofcontract.RoleReproduction, "bob", "GET"),
		},
		Oracle: proofcontract.Oracle{
			Verdict: proofcontract.VerdictConfirmed, Rule: "canary_marker",
			Detail: "owner canary marker present under bob, controls clean",
		},
		Reproduction: proofcontract.Reproduction{Runs: 2, SecondRunConfirmed: true},
		Safety: proofcontract.Safety{
			ScopeHosts: []string{"127.0.0.1:8888"}, Methods: []string{"GET"},
			RedirectsFollowed: false, WritesExcluded: true,
		},
		Redaction:   proofcontract.Redaction{Attested: true, Fields: []string{"authorization", "cookie", "canary_marker"}},
		Remediation: "Scope the lookup by owner in the data layer; return 404 for non-owned objects; add a two-user regression test.",
	}
}

func bolaPack() proofcontract.Pack {
	return fixturePack("BOLA: bob accessed alice's private object", "high", "API1:2023", "CWE-639", hashA)
}

func bflaPack() proofcontract.Pack {
	p := fixturePack("BFLA: bob (low-privilege) achieved a privileged function reserved for admin",
		"critical", "API5:2023", "CWE-863", hashB)
	p.Identities = proofcontract.Identities{Owner: "admin", AccessedAs: "bob"}
	p.Exchanges[0].Identity = "admin"
	return p
}

func matrixRows() []matrixreport.Row {
	return []matrixreport.Row{
		{Name: "vehicle-read", Kind: "read", Method: "GET", Verdict: "CONFIRMED",
			Class: "object_read", Reportable: true, CleanupVerified: true,
			Detail: "canary confirmed twice"},
		{Name: "address-delete", Kind: "write", Method: "DELETE", Verdict: "CONFIRMED",
			Candidate: true, CleanupVerified: false, Detail: "confirmed once"},
		{Name: "order-read", Kind: "read", Method: "GET", Verdict: "NOT_CONFIRMED",
			CleanupVerified: true, Detail: "refused"},
	}
}

func TestBuildAggregatesConfirmedOnly(t *testing.T) {
	refused := bolaPack()
	refused.Canary.MarkerSHA256 = hashC
	refused.Finding.Title = "BOLA: bob accessed alice's other object"
	refused.Oracle.Verdict = proofcontract.VerdictRefused
	r, err := Build(Input{
		Title: "Acme assessment", Client: "Acme", Date: "2026-12-16",
		Packs:  []proofcontract.Pack{bolaPack(), bflaPack(), bolaPack(), refused},
		Matrix: matrixRows(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 2 || r.Duplicates != 1 || len(r.Excluded) != 1 {
		t.Fatalf("findings=%d dup=%d excluded=%d", len(r.Findings), r.Duplicates, len(r.Excluded))
	}
	// Severity sort: critical BFLA first.
	if r.Findings[0].Class != "function_level" || r.Findings[1].Class != "object_read" {
		t.Fatalf("classes %s, %s", r.Findings[0].Class, r.Findings[1].Class)
	}
	if r.BySeverity["critical"] != 1 || r.BySeverity["high"] != 1 ||
		r.ByClass["function_level"] != 1 || r.ByClass["object_read"] != 1 {
		t.Fatalf("counts sev=%v class=%v", r.BySeverity, r.ByClass)
	}
	md := Markdown(r)
	for _, want := range []string{
		"# Acme assessment", "## Executive summary", "**2 confirmed finding(s).**",
		"| critical | 1 |", "| Function-level — BFLA (function_level) | 1 |",
		"### F1. BFLA:", "OWASP: API5:2023", "CWE: CWE-863",
		"Proof value SHA-256: `" + hashB + "`",
		"#### Comparison matrix", "| owner_baseline | admin |",
		"#### Remediation", "#### Retest instructions",
		"## Methodology", "second clean run", "## Scope and guardrails",
		"127.0.0.1:8888", "## Authorization matrix",
		"Cleanup not verified for **address-delete**",
		"## Triage (not findings)", "## Limitations (honest)",
		"never \"the application is secure\"",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	html := HTML(r)
	for _, want := range []string{
		"<!DOCTYPE html>", "<h2 id=\"summary-heading\">Executive summary</h2>",
		"<strong>2 confirmed finding(s).</strong>", "F1. BFLA:",
		"<code>" + hashB + "</code>", "Retest instructions",
		"Methodology", "Limitations (honest)",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("html missing %q", want)
		}
	}
	if strings.Contains(html, "<script") || strings.Contains(html, "http://127.0.0.1:8888/identity") == false {
		t.Errorf("html should be script-free and carry the redacted URL")
	}
}

func TestRedactionNeverEmitsRawSecrets(t *testing.T) {
	marker := "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef"
	bearerTok := "abcdef0123456789" + "SECRET" + "TOKEN"
	bearer := "Bearer " + bearerTok
	jwt := "eyJ" + "hbGciOiJI" + "UzI1NiJ9" + "." + "eyJ" + "zdWIiOiIx" +
		"MjM0NTY3ODkwIn0" + "." + "signature" + "part123"
	const email = "alice.private@example.com"
	apiKeyVal := "supersecret" + "value123"
	tokenVal := "anothersecret" + "456"
	remediationVal := "remediation" + "secret789"
	queryVal := "querysecret" + "000"
	p := bolaPack()
	p.Finding.Title = "BOLA: bob accessed alice's private object " + marker
	p.Oracle.Detail = "marker " + marker + " auth " + bearer + " jwt " + jwt +
		" owner " + email + " api_key=" + apiKeyVal + " token: " + tokenVal
	p.Remediation = "Rotate token=" + remediationVal + " and check " + email
	for i := range p.Exchanges {
		p.Exchanges[i].URL = "http://127.0.0.1:8888/api/vehicle/123?token=" + queryVal + "&x=" + marker
	}
	rows := matrixRows()
	rows[0].Detail = "saw " + marker + " " + bearer + " " + email
	r, err := Build(Input{
		Title: "Report " + marker, Client: email,
		Packs: []proofcontract.Pack{p}, Matrix: rows,
	})
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{marker, bearerTok, jwt, email,
		apiKeyVal, tokenVal, remediationVal, queryVal}
	for name, out := range map[string]string{"markdown": Markdown(r), "html": HTML(r)} {
		for _, secret := range secrets {
			if strings.Contains(out, secret) {
				t.Errorf("%s leaked %q", name, secret)
			}
		}
		if !strings.Contains(out, hashA) {
			t.Errorf("%s lost the proof hash", name)
		}
		if !strings.Contains(out, "[redacted") {
			t.Errorf("%s shows no redaction placeholder", name)
		}
	}
}

func TestMatrixOnlyAndGapFlag(t *testing.T) {
	r, err := Build(Input{Matrix: matrixRows(), Owner: "alice", AccessedAs: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	md := Markdown(r)
	for _, want := range []string{"No confirmed findings", "None confirmed.",
		"**Gap flagged:** 1 reportable matrix row(s) but 0 confirmed pack(s)"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.Contains(HTML(r), "Gap flagged") {
		t.Error("html missing gap flag")
	}
}

func TestBuildRejectsInvalidAndEmpty(t *testing.T) {
	if _, err := Build(Input{}); err == nil {
		t.Fatal("empty input accepted")
	}
	bad := bolaPack()
	bad.Canary.MarkerSHA256 = "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef" // raw marker, not a hash
	if _, err := Build(Input{Packs: []proofcontract.Pack{bad}}); err == nil ||
		!strings.Contains(err.Error(), "fails proof contract") {
		t.Fatalf("invalid pack err=%v", err)
	} else if strings.Contains(err.Error(), "0123456789abcdef") {
		t.Fatalf("error leaked raw marker: %v", err)
	}
}

func TestClassDerivation(t *testing.T) {
	cases := []struct{ title, owasp, want string }{
		{"BOLA: bob deleted alice's private object", "API1:2023", "object_delete"},
		{"BOLA: bob modified alice's private object", "API1:2023", "object_write"},
		{"BOLA: bob transitioned state of alice's private object", "API1:2023", "state_transition"},
		{"BOLA: bob received a cached copy of alice's private object", "API1:2023", "cache_leak"},
		{"BOLA: bob accessed alice's private object", "API1:2023", "object_read"},
		{"Something else entirely", "API5:2023", "function_level"},
		{"Something else entirely", "API1:2023", "access_control"},
	}
	for _, c := range cases {
		p := fixturePack(c.title, "high", c.owasp, "CWE-639", hashA)
		if got := deriveClass(p); got != c.want {
			t.Errorf("%q/%s class=%s want %s", c.title, c.owasp, got, c.want)
		}
	}
}

func TestDeterministicAndHTMLEscapes(t *testing.T) {
	p := bolaPack()
	p.Finding.Title = "BOLA: bob accessed alice's private object <script>alert(1)</script>"
	in := Input{Packs: []proofcontract.Pack{p}, Matrix: matrixRows()}
	r1, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if Markdown(r1) != Markdown(r2) || HTML(r1) != HTML(r2) {
		t.Fatal("output not deterministic")
	}
	if strings.Contains(HTML(r1), "<script>alert(1)</script>") {
		t.Fatal("html injection not escaped")
	}
	if !strings.Contains(HTML(r1), "&lt;script&gt;") {
		t.Fatal("escaped title missing")
	}
	// Inputs never mutated.
	if in.Packs[0].Finding.Title != p.Finding.Title || len(in.Matrix) != 3 {
		t.Fatal("input mutated")
	}
}

func TestWritesUsedAndScopeUnion(t *testing.T) {
	p := bolaPack()
	p.Safety.WritesExcluded = false
	p.Safety.Methods = []string{"GET", "PUT"}
	r, err := Build(Input{Packs: []proofcontract.Pack{p}})
	if err != nil {
		t.Fatal(err)
	}
	if !r.WritesUsed {
		t.Fatal("writes not flagged")
	}
	if md := Markdown(r); !strings.Contains(md, "State-changing writes used: true") ||
		!strings.Contains(md, "Methods used: GET, PUT") {
		t.Fatalf("scope section wrong:\n%s", md)
	}
}
