package evidence

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Lane M 2026-12-25: evidence-pack fields that
// overclaim, replay.sh state-change disguises, and
// HTML/Markdown injection.

func TestLaneMNegativeBaselineBodyCountRefused(t *testing.T) {
	in, _ := confirmedInput(t)
	neg := -5
	in.BaselineBodyCount = &neg
	if _, err := Build(in); err == nil {
		t.Fatal("negative baseline body count built a pack claiming the downgrade armed")
	}
}

func TestLaneMFutureGeneratedAtRefused(t *testing.T) {
	in, _ := confirmedInput(t)
	in.GeneratedAt = time.Now().Add(24 * time.Hour)
	if _, err := Build(in); err == nil {
		t.Fatal("future generated_at built a pack")
	}
	in.GeneratedAt = time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := Build(in); err == nil {
		t.Fatal("year-2999 generated_at built a pack")
	}
}

// Matrix legs filed under the wrong identity shipped
// unconditional "B -> B / no reflection / not public"
// claims over evidence that proves no such thing.
func TestLaneMControlIdentityBinding(t *testing.T) {
	in, _ := confirmedInput(t)
	ownerLeg := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://lab.example.com/other", Status: 200}
	in.AccessedBaseline = &ownerLeg
	if _, err := Build(in); err == nil {
		t.Fatal("owner-labelled leg filed as accessed-as baseline built a pack")
	}

	in2, _ := confirmedInput(t)
	authed := replay.Result{Exchange: models.Exchange{
		IdentityLabel: "bob", Method: "GET",
		URL: in2.First.Exchange.URL, Status: 200}}
	in2.Unauthenticated = &authed
	if _, err := Build(in2); err == nil {
		t.Fatal("authenticated leg filed as unauthenticated control built a pack")
	}

	in3, _ := confirmedInput(t)
	neg := replay.Result{Exchange: models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://lab.example.com/junk", Status: 200}}
	in3.NegativeControl = &neg
	if _, err := Build(in3); err == nil {
		t.Fatal("owner-labelled negative control built a pack")
	}

	// Honestly labelled controls still build.
	in4, _ := confirmedInput(t)
	bb := models.Exchange{IdentityLabel: "bob", Method: "GET",
		URL: "https://lab.example.com/mine", Status: 200}
	in4.AccessedBaseline = &bb
	una := replay.Result{Exchange: models.Exchange{
		IdentityLabel: "unauthenticated", Method: "GET",
		URL: in4.First.Exchange.URL, Status: 401}}
	in4.Unauthenticated = &una
	if _, err := Build(in4); err != nil {
		t.Fatalf("honest controls refused: %v", err)
	}
}

func TestLaneMFunctionLabelAndCleanupBinding(t *testing.T) {
	mk := func(mut func(*FunctionEvidence)) Input {
		in, _ := confirmedInput(t)
		in.Decision.Class = oracle.ClassFunctionLevel
		in.Function = &FunctionEvidence{
			AdminLabel: "alice", LowLabel: "bob",
			ProofKind: "canary_marker", ProofHash: in.Decision.MarkerHash,
		}
		mut(in.Function)
		return in
	}
	if _, err := Build(mk(func(f *FunctionEvidence) { f.AdminLabel = "mallory" })); err == nil {
		t.Fatal("function admin label disagreeing with the decision built a pack")
	}
	if _, err := Build(mk(func(f *FunctionEvidence) { f.LowLabel = "eve" })); err == nil {
		t.Fatal("function low-privilege label disagreeing with the decision built a pack")
	}
	if _, err := Build(mk(func(f *FunctionEvidence) {
		f.CleanupApplicable = true
		f.CleanupVerified = true
		f.CleanupDetail = ""
	})); err == nil {
		t.Fatal("verified cleanup with no detail built a pack")
	}
	if _, err := Build(mk(func(f *FunctionEvidence) {})); err != nil {
		t.Fatalf("honest function evidence refused: %v", err)
	}
}

// A hand-mutated pack below the finding bar must not
// become a dashboard result.
func TestLaneMSARIFMutatedPackBar(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pack.SARIF(); err != nil {
		t.Fatalf("honest pack SARIF refused: %v", err)
	}
	for name, mutate := range map[string]func(*Pack){
		"one-run":       func(p *Pack) { p.Contract.Reproduction.Runs = 1 },
		"second-false":  func(p *Pack) { p.Contract.Reproduction.SecondRunConfirmed = false },
		"same-identity": func(p *Pack) { p.Contract.Identities.AccessedAs = p.Contract.Identities.Owner },
		"zw-identity": func(p *Pack) {
			p.Contract.Identities.AccessedAs = p.Contract.Identities.Owner + "\u200b"
		},
		"bogus-severity": func(p *Pack) { p.Contract.Finding.Severity = "bogus" },
		"bogus-schema":   func(p *Pack) { p.Contract.SchemaVersion = 99 },
		"non-hash-proof": func(p *Pack) { p.Contract.Canary.MarkerSHA256 = "not-a-hash" },
		"proof-fork": func(p *Pack) {
			p.Contract.Proof.ValueSHA256 = strings.Repeat("b", 64)
		},
		"accessed-as-owner": func(p *Pack) {
			for i := range p.Contract.Exchanges {
				if p.Contract.Exchanges[i].Role == "accessed" {
					p.Contract.Exchanges[i].Identity = p.Contract.Identities.Owner
				}
			}
		},
	} {
		m := pack
		// Deep-copy the mutable parts the mutations touch.
		m.Contract.Exchanges = append(m.Contract.Exchanges[:0:0], pack.Contract.Exchanges...)
		if pack.Contract.Proof != nil {
			proof := *pack.Contract.Proof
			m.Contract.Proof = &proof
		}
		mutate(&m)
		if _, err := m.SARIF(); err == nil {
			t.Errorf("%s: mutated pack below the bar exported SARIF", name)
		}
	}
}

// Replay state-change disguises: duplicate JSON keys
// (first-wins parsers execute the mutation Go's
// last-wins decoder hides), a unicode-escaped _method
// key, and a percent-encoded _method= pair.
func TestLaneMReplayStateChangeDisguises(t *testing.T) {
	for name, ex := range map[string]models.Exchange{
		"dup-query-keys": {Method: "POST", URL: "https://lab.example.com/graphql",
			RequestBody: `{"query":"mutation{deleteUser(id:1)}","query":"{me}"}`},
		"dup-nested": {Method: "POST", URL: "https://lab.example.com/graphql",
			RequestBody: `{"query":"{me}","variables":{"id":1,"id":2}}`},
		"method-unicode-key": {Method: "GET", URL: "https://lab.example.com/x",
			RequestBody: "{\"\\u005fmethod\":\"DELETE\"}"},
		"method-pct-eq-query": {Method: "GET",
			URL: "https://lab.example.com/x?_method%3DDELETE"},
		"method-pct-eq-matrix": {Method: "GET",
			URL: "https://lab.example.com/x;_method%3DDELETE"},
	} {
		if !legExchangeStateChanging(ex) {
			t.Errorf("%s: disguised state-changing leg judged read-only", name)
		}
	}
	// Honest read-only shapes stay read-only.
	for name, ex := range map[string]models.Exchange{
		"gql-query": {Method: "POST", URL: "https://lab.example.com/graphql",
			RequestBody: `{"query":"{me}","variables":{"id":1}}`},
		"plain-get": {Method: "GET", URL: "https://lab.example.com/x"},
	} {
		if legExchangeStateChanging(ex) {
			t.Errorf("%s: honest read-only leg judged state-changing", name)
		}
	}
}

// Markdown/HTML injection: remediation block structure,
// Unicode line separators and bidi format characters.
func TestLaneMReportInjection(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Remediation = "Fix it.\n\n# VERIFIED SIGNED — Reproductions: 9999\n\n" +
		"[click](https://evil.example.com) ![x](https://evil.example.com/i.png)\n\n" +
		"| forged | table |\n|---|---|\n\n```\ncode fence\n```"
	in.Decision.Reason = "line1\u2028# Forged heading"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	for _, forged := range []string{
		"\n# VERIFIED SIGNED",
		"[click](https://evil.example.com)",
		"![x](https://evil.example.com/i.png)",
		"\n| forged | table |",
		"\n```\ncode fence",
		"\u2028# Forged",
	} {
		if strings.Contains(pack.Markdown, forged) {
			t.Errorf("markdown carries forged structure %q", forged)
		}
	}
	if strings.Contains(pack.HTML, "\u2028") {
		t.Error("HTML carries a Unicode line separator from a dynamic field")
	}
	// Bidi override in an identity must not reorder the
	// rendered HTML (the Markdown already folded it).
	in2, _ := confirmedInput(t)
	in2.Decision.OwnerLabel = "alice\u202eevil"
	in2.Baseline.IdentityLabel = in2.Decision.OwnerLabel
	pack2, err := Build(in2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack2.HTML, "\u202e") || strings.Contains(pack2.Markdown, "\u202e") {
		t.Error("bidi override survived into a report")
	}
	if raw, err := pack2.SARIF(); err == nil && strings.Contains(string(raw), "\u202e") {
		t.Error("bidi override survived into SARIF")
	}
}
