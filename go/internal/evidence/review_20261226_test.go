package evidence

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Review 2026-12-26 (wave 2): secret/marker leakage
// shapes and hand-edited-pack overclaims in the rendered
// artefacts (Markdown, HTML, SARIF, replay.sh, sealed
// pack directory).

const (
	reviewSecret = "hunter2-secret-value"
	reviewPriv   = "owner-private-value-12345"
)

func reviewPrivateInput(t *testing.T) Input {
	t.Helper()
	in, _ := confirmedInput(t)
	in.Decision.Rule = oracle.RulePrivateValue
	in.Decision.Field = "email"
	in.Decision.MarkerHash = hashOf(reviewPriv)
	in.PrivateValue = &PrivateValueEvidence{Field: "email", Value: reviewPriv}
	return in
}

func reviewArtefacts(t *testing.T, pack Pack) map[string]string {
	t.Helper()
	sarif, err := pack.SARIF()
	if err != nil {
		t.Fatalf("SARIF: %v", err)
	}
	return map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown,
		"html": pack.HTML, "sarif": string(sarif),
		"replay": pack.ReplayScript,
	}
}

// Credential shapes the free-text scrubber did not know:
// colon/YAML values, XML element content, single-quoted
// JSON-ish fields and quoted form values rode verbatim
// into every artefact through the oracle reason (and,
// via the same scrubber, traces and replay bodies).
func TestReview20261226CredentialShapesScrubbed(t *testing.T) {
	for name, shape := range map[string]string{
		"colon-password":    "login password: " + reviewSecret,
		"colon-token":       "saw token: " + reviewSecret,
		"yaml-api-key":      "api_key: " + reviewSecret,
		"xml-token":         "<token>" + reviewSecret + "</token>",
		"xml-password":      "<user><password>" + reviewSecret + "</password></user>",
		"single-quote-json": "{'token': '" + reviewSecret + "'}",
		"form-single-quote": "token='" + reviewSecret + "'",
		"form-double-quote": `token="` + reviewSecret + `"`,
	} {
		in := reviewPrivateInput(t)
		in.Decision.Reason = shape
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, reviewSecret) {
				t.Errorf("%s: credential leaked into %s", name, art)
			}
		}
	}
	// Positive control: ordinary prose about credentials
	// is not a value shape and stays readable.
	in := reviewPrivateInput(t)
	in.Decision.Reason = "bob received alice's private value; authorization was not checked"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, "authorization was not checked") {
		t.Error("ordinary credential prose was scrubbed from the report")
	}
}

// The raw private proof value in disguise — base64, hex,
// HTML entity, \u escape, fullwidth letter, zero-width
// split — is still the proof value. encodedForms only
// knew percent/query/path spellings, so every other
// encoding leaked into the artefacts.
func TestReview20261226PrivateValueDisguisesMasked(t *testing.T) {
	for name, shape := range map[string]string{
		"base64":      base64.StdEncoding.EncodeToString([]byte(reviewPriv)),
		"base64-raw":  base64.RawURLEncoding.EncodeToString([]byte(reviewPriv)),
		"hex":         hex.EncodeToString([]byte(reviewPriv)),
		"html-entity": "&#111;" + reviewPriv[1:],
		"u-escape":    `\u006f` + reviewPriv[1:],
		"fullwidth":   "ｏ" + reviewPriv[1:],
		"zw-split":    strings.Replace(reviewPriv, "private", "priv\u200bate", 1),
		"vs-split":    strings.Replace(reviewPriv, "private", "priv\ufe0fate", 1),
		"upper-case":  strings.ToUpper(reviewPriv),
	} {
		in := reviewPrivateInput(t)
		in.Decision.Reason = "saw " + shape
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, shape) {
				t.Errorf("%s: disguised private value leaked into %s", name, art)
			}
		}
	}
}

// Credential query parameters the URL scrubber did not
// know (authcode/pass/pin) carried the secret into the
// pack JSON, both reports and replay.sh, where the
// reviewer's run would send it back to the target.
func TestReview20261226CredentialURLParamsScrubbed(t *testing.T) {
	for _, q := range []string{
		"?authcode=" + reviewSecret,
		"?pass=" + reviewSecret,
		"?pin=" + reviewSecret,
	} {
		in, _ := confirmedInput(t)
		in.First.Exchange.URL += q
		in.Second.Exchange.URL += q
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", q, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, reviewSecret) {
				t.Errorf("%s: credential leaked into %s", q, art)
			}
		}
	}
}

// SARIF is a dashboard finding: a hand-mutated pack that
// no longer clears the proof contract (class-mislabelled
// title/OWASP, credential URL, disguised marker in the
// detail, v1 label over v2 fields) must not export as a
// level=error result, and an honestly-spelled API5 pack
// (lowercase, padded, suffixed) must be labelled BFLA,
// never BOLA.
func TestReview20261226SARIFContractBarAndClass(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pack.SARIF(); err != nil {
		t.Fatalf("genuine pack SARIF refused: %v", err)
	}
	mutate := func(mut func(*proofcontract.Pack)) Pack {
		m := pack
		m.Contract.Exchanges = append(
			[]proofcontract.Exchange{}, pack.Contract.Exchanges...)
		m.Contract.Safety.Methods = append(
			[]string{}, pack.Contract.Safety.Methods...)
		if pack.Contract.Proof != nil {
			proof := *pack.Contract.Proof
			m.Contract.Proof = &proof
		}
		mut(&m.Contract)
		return m
	}
	for name, mut := range map[string]func(*proofcontract.Pack){
		"title-bfla-owasp-api1": func(c *proofcontract.Pack) {
			c.Finding.Title = "BFLA: bob achieved an admin function"
		},
		"credential-url": func(c *proofcontract.Pack) {
			c.Exchanges[1].URL += "?key=" + reviewSecret
		},
		"v1-label-v2-fields": func(c *proofcontract.Pack) {
			c.SchemaVersion = proofcontract.LegacySchemaVersion
		},
		"no-remediation": func(c *proofcontract.Pack) { c.Remediation = "" },
		"out-of-scope-url": func(c *proofcontract.Pack) {
			c.Exchanges[1].URL = "https://evil.example.com/api/notes/1"
			c.Exchanges[2].URL = "https://evil.example.com/api/notes/1"
		},
	} {
		if _, err := mutate(mut).SARIF(); err == nil {
			t.Errorf("%s: pack below the proof contract exported SARIF", name)
		}
	}
	for name, owasp := range map[string]string{
		"lowercase": "api5:2023",
		"padded":    "API5:2023 ",
		"suffixed":  "API5:2023 Broken Function Level Authorization",
	} {
		m := mutate(func(c *proofcontract.Pack) {
			c.Finding.Title = "BFLA: bob achieved an admin function"
			c.Finding.OWASP = owasp
			c.Finding.CWE = "CWE-863"
		})
		raw, err := m.SARIF()
		if err != nil {
			t.Fatalf("%s: honest BFLA pack SARIF refused: %v", name, err)
		}
		if !strings.Contains(string(raw), "BFLA-") ||
			strings.Contains(string(raw), "BOLA-") {
			t.Errorf("%s: BFLA pack mislabelled in SARIF", name)
		}
	}
}

// WritePack seals what it is handed: a hand-assembled
// pack whose contract is refused/invalid, or whose
// contract JSON disagrees with the contract struct, must
// not be written and manifest-sealed as evidence.
func TestReview20261226WritePackValidatesContract(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "genuine")
	if err := WritePack(dir, pack); err != nil {
		t.Fatalf("genuine pack WritePack refused: %v", err)
	}
	refused := pack
	refused.Contract.Oracle.Verdict = proofcontract.VerdictRefused
	dir = filepath.Join(t.TempDir(), "refused")
	if err := WritePack(dir, refused); err == nil {
		t.Error("refused-verdict pack was written and sealed")
	}
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); !os.IsNotExist(err) {
		t.Error("refused pack left a sealed manifest behind")
	}
	forked := pack
	forked.ContractJSON = []byte(strings.Replace(
		string(pack.ContractJSON), `"runs": 2`, `"runs": 99`, 1))
	dir = filepath.Join(t.TempDir(), "forked")
	if err := WritePack(dir, forked); err == nil {
		t.Error("pack whose JSON forks from its contract was written and sealed")
	}
}

// Remediation block structure: a setext heading /
// thematic break forged report structure the heading/
// fence/table neutralisation did not cover.
func TestReview20261226RemediationSetextNeutralised(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Remediation = "Fix it.\n\nVERIFIED SIGNED\n===\n\n---\n"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack.Markdown, "\nVERIFIED SIGNED\n===\n") {
		t.Error("remediation forged a setext heading in the Markdown report")
	}
	if strings.Contains(pack.Markdown, "\n---\n") {
		t.Error("remediation forged a thematic break in the Markdown report")
	}
	if !strings.Contains(pack.Markdown, "VERIFIED SIGNED") {
		t.Error("remediation text was dropped instead of neutralised")
	}
}

// Function-leg traces are rendered in the Markdown
// report: credential shapes and encoded proof values in
// a trace must be masked there exactly as in the reason.
func TestReview20261226FunctionTraceScrubbed(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassFunctionLevel
	in.Decision.Rule = oracle.RulePrivateValue
	in.Decision.MarkerHash = hashOf(reviewPriv)
	in.Function = &FunctionEvidence{
		AdminLabel: "alice", LowLabel: "bob",
		ProofKind: "private_value", ProofHash: hashOf(reviewPriv),
		ProofField: "email", RedactValues: []string{reviewPriv},
		Legs: []FunctionLeg{{
			Name: "Low-privilege", Identity: "bob", Method: "GET",
			URL: in.First.Exchange.URL, Status: 200, ProofPresent: "yes",
			Trace: "password: " + reviewSecret + " <token>" + reviewSecret +
				"</token> " + base64.StdEncoding.EncodeToString([]byte(reviewPriv)),
		}},
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack.Markdown, reviewSecret) {
		t.Error("credential shape in a function trace leaked into Markdown")
	}
	if strings.Contains(pack.Markdown,
		base64.StdEncoding.EncodeToString([]byte(reviewPriv))) {
		t.Error("base64 proof value in a function trace leaked into Markdown")
	}
	_ = models.Exchange{}
}
