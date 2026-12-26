package evidence

// Adversarial hardening 2026-12-19: marker/private-value
// leakage across every artefact, URL credential scrubbing
// (camelCase / bracketed / encoded / unparseable forms),
// delete + GraphQL class titles and replay warnings, and
// Markdown/HTML/SARIF/shell escaping. Each case was
// confirmed failing against the pre-fix code.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func artefacts20261219(t *testing.T, pack Pack) map[string]string {
	t.Helper()
	sarif, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown,
		"html": pack.HTML, "script": pack.ReplayScript,
		"sarif": string(sarif),
	}
}

func assertNoSecrets20261219(t *testing.T, pack Pack, secrets ...string) {
	t.Helper()
	for name, artefact := range artefacts20261219(t, pack) {
		for _, secret := range secrets {
			if secret != "" && strings.Contains(artefact, secret) {
				t.Errorf("%s leaks %q", name, secret)
			}
		}
	}
}

// A BFLA private value (and a canary marker) planted in
// every caller-controlled field — reason, rule, labels,
// leg name/identity/proof, trace, cleanup, remediation,
// GraphQL request body, encoded URL value — must reach
// no artefact. RedactValues is the contract: Build masks
// them wherever they might ride, not only in URL/trace.
func TestHardening20261219FunctionPrivateValueEverywhere(t *testing.T) {
	private := "admin-only-private-value-7f3"
	encodedPrivate := "admin%2Donly%2Dprivate%2Dvalue%2D7f3"
	marker := "b0la-canary-" + strings.Repeat("a", 32)
	owner := "admin-" + private
	accessed := "bob-" + private
	d := oracle.Decision{
		Verdict: oracle.Confirmed, Rule: "rule-" + private,
		Class: oracle.ClassFunctionLevel, OwnerLabel: owner, AccessedAs: accessed,
		Reportable: true, Reproductions: 2,
		Reason:    "proof " + private + " and marker " + marker + " seen",
		FieldPath: "data." + private,
	}
	ex := func(label string) models.Exchange {
		return models.Exchange{
			IdentityLabel: label, Method: "POST",
			URL: "http://127.0.0.1:8888/graphql?note=" + private +
				"&note2=" + encodedPrivate + "&accessToken=tok-secret-1",
			Status: 200, ResponseBody: `{"note":"` + private + `"}`,
			RequestBody: `{"query":"mutation { promote }","variables":{"note":"` +
				private + `","marker":"` + marker +
				`","accessToken":"gql-secret-1"}}`,
		}
	}
	build := func(proofKind string) (Pack, error) {
		return Build(Input{
			Decision: d, Baseline: ex(owner),
			First:       replay.Result{Exchange: ex(accessed)},
			Second:      replay.Result{Exchange: ex(accessed)},
			Remediation: "Fix it; never echo " + private + " or " + marker,
			Function: &FunctionEvidence{
				AdminLabel: "admin-" + private, LowLabel: "bob-" + private,
				ProofKind: proofKind, ProofHash: hashOf(private),
				Legs: []FunctionLeg{
					{Name: "Admin " + private, Identity: owner, Method: "POST",
						URL:    "http://127.0.0.1:8888/graphql?x=" + encodedPrivate,
						Status: 200, ProofPresent: "yes-" + private,
						Trace: "POST /graphql -> 200\nAuthorization: Bearer trace-secret-1\n" +
							"Cookie: session=cookie-secret-1\n< body: " + private + " " + marker},
					{Name: "Low-privilege", Identity: accessed, Method: "POST",
						URL: "http://127.0.0.1:8888/graphql", Status: 200, ProofPresent: "yes"},
					{Name: "Unauthenticated", Identity: "unauthenticated", Method: "POST",
						URL: "http://127.0.0.1:8888/graphql", Status: 401, ProofPresent: "no"},
				},
				CleanupApplicable: true, CleanupVerified: false,
				CleanupDetail: "left " + private + " / " + marker + " behind",
				RedactValues:  []string{private},
			},
		})
	}
	// Schema v2 (2026-12-23): proof.kind is an enum in the
	// contract, so a hostile kind carrying the private
	// value fails closed — and the error must not echo it.
	if _, err := build("private_value-" + private); err == nil {
		t.Fatal("hostile proof kind must be refused")
	} else if strings.Contains(err.Error(), private) {
		t.Fatalf("proof-kind error echoes private value: %v", err)
	}
	pack, err := build("private_value")
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets20261219(t, pack, private, encodedPrivate, marker,
		"tok-secret-1", "gql-secret-1", "trace-secret-1", "cookie-secret-1")
	if !strings.HasPrefix(pack.Contract.Finding.Title, "BFLA:") {
		t.Errorf("title = %q, want BFLA title", pack.Contract.Finding.Title)
	}
}

// Marker + structure injection through remediation, rule,
// class, method, field path and write hashes: no artefact
// carries the raw marker, Markdown structure cannot be
// forged, HTML carries the payload only escaped, and a
// hand-mutated contract still cannot leak a marker via
// SARIF properties/help.
func TestHardening20261219MarkerEscapingEverywhere(t *testing.T) {
	in, marker := confirmedInput(t)
	in.Decision.OwnerLabel = "alice<script>alert(1)</script>"
	in.Baseline.IdentityLabel = in.Decision.OwnerLabel
	in.Decision.Rule = "rule\n## ForgedRule " + marker
	in.Decision.Class = oracle.Class("object_delete\n## ForgedClass " + marker)
	in.Decision.FieldPath = "data." + marker + "<script>alert(1)</script>"
	in.Remediation = "Fix " + marker + " <script>alert(1)</script>"
	hostileMethod := "GET\n## ForgedMethod |cell"
	in.Baseline.Method = hostileMethod
	in.First.Exchange.Method = hostileMethod
	in.Second.Exchange.Method = hostileMethod
	in.Write = &WriteEvidence{
		Method: "DELETE", PreStatus: 200, PostStatus: 404,
		PreStateHash:  strings.Repeat("a", 64),
		PostStateHash: strings.Repeat("b", 64),
		CleanupDetail: "cleaned " + marker + " <script>alert(1)</script>",
	}
	// Schema v2 (2026-12-23): the write record is in the
	// contract and pre/post must be real hashes, so a
	// hostile "hash" carrying the marker fails closed
	// without echoing it, instead of rendering escaped.
	hostile := in
	hostileWrite := *in.Write
	hostileWrite.PreStateHash = marker + "`\n## ForgedHash"
	hostile.Write = &hostileWrite
	if _, err := Build(hostile); err == nil {
		t.Fatal("hostile write hash must be refused")
	} else if strings.Contains(err.Error(), marker) {
		t.Fatalf("write-hash error echoes marker: %v", err)
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets20261219(t, pack, marker, "<script>alert(1)</script>")
	for _, forged := range []string{"\n## ForgedRule", "\n## ForgedClass",
		"\n## ForgedMethod", "\n## ForgedHash", "|cell"} {
		if strings.Contains(pack.Markdown, forged) {
			t.Errorf("markdown structure forged via %q:\n%s", forged, pack.Markdown)
		}
	}
	if !strings.Contains(pack.HTML, "&lt;script&gt;") {
		t.Errorf("html does not carry payload escaped:\n%s", pack.HTML)
	}

	// SARIF is a public exporter on a mutable Pack: marker
	// values smuggled into contract fields after Build
	// must never reach a dashboard. Review 2026-12-26:
	// SARIF requires the whole proof contract, so the
	// mutated pack is refused outright (problems
	// withheld) instead of masked-and-exported.
	pack.Contract.Remediation += " " + marker
	pack.Contract.Identities.Owner += " " + marker
	pack.Contract.Oracle.Detail += " " + marker
	pack.Contract.Oracle.Rule += " " + marker
	for i := range pack.Contract.Exchanges {
		if pack.Contract.Exchanges[i].Role == "accessed" {
			pack.Contract.Exchanges[i].Method += " " + marker
		}
	}
	raw, err := pack.SARIF()
	if err == nil {
		t.Fatal("marker-mutated contract exported SARIF")
	}
	if strings.Contains(string(raw), marker) ||
		strings.Contains(err.Error(), marker) {
		t.Errorf("SARIF leaks marker from mutated contract:\n%s", raw)
	}
}

// Credential-shaped URL parameters in the shapes real
// apps use — camelCase, bracketed, authorization — plus
// matrix params, percent-encoded markers and unparseable
// URLs carrying userinfo. Innocuous names that merely
// contain a sensitive substring stay readable.
func TestHardening20261219URLCredentialScrubbing(t *testing.T) {
	hex := strings.Repeat("c", 32)
	marker := "b0la-canary-" + hex
	secrets := []string{
		"accessToken", "refreshToken", "idToken", "bearerToken",
		"csrfToken", "apiToken", "clientSecret", "secretKey",
		"privateKey", "sessionId", "userPassword", "otpCode",
		"authorization", "token[]", "auth[0]",
	}
	for _, name := range secrets {
		got := scrubEvidenceURL("https://lab.example/api/notes/1?" +
			name + "=s3cr3t-value&view=full")
		if strings.Contains(got, "s3cr3t-value") {
			t.Errorf("param %q not scrubbed: %s", name, got)
		}
		if !strings.Contains(got, "view=full") {
			t.Errorf("param %q scrub dropped readable params: %s", name, got)
		}
	}
	for _, raw := range []string{
		"https://lab.example/api/notes/1;accessToken=s3cr3t-value",
		"https://lab.example/api/notes/1;sessionId=s3cr3t-value?view=full",
		"http://alice:s3cr3t-pw@ho st.example/api/notes/1?view=full",
		"https://lab.example/api/notes/1?note=b0la-canary%2D" + hex,
		"https://lab.example/api/b0la-canary%2D" + hex + "/1",
		"https://lab.example/api/notes/1?note=" + marker,
	} {
		got := scrubEvidenceURL(raw)
		for _, secret := range []string{"s3cr3t-value", "s3cr3t-pw",
			marker, "b0la-canary%2D" + hex} {
			if strings.Contains(got, secret) {
				t.Errorf("scrub(%q) = %q leaks %q", raw, got, secret)
			}
		}
	}
	readable := scrubEvidenceURL(
		"https://lab.example/api/notes/1?monkey=banana&author=alice&view=full")
	for _, want := range []string{"monkey=banana", "author=alice", "view=full"} {
		if !strings.Contains(readable, want) {
			t.Errorf("readable param %q lost: %s", want, readable)
		}
	}
}

// A recorded method is data, never shell syntax: token
// characters that are shell operators (| & ` ' $ *) must
// be quoted in the replay script, not emitted bare.
func TestHardening20261219ShellMethodQuoting(t *testing.T) {
	for _, method := range []string{
		"GET|id", "GET`id`", "GET&id", "GET'id", "GET$HOME", "GET*",
	} {
		in, _ := confirmedInput(t)
		in.Baseline.Method = method
		in.First.Exchange.Method = method
		in.Second.Exchange.Method = method
		pack, err := Build(in)
		if err != nil {
			t.Fatal(err)
		}
		quoted := "-X '" + strings.ToUpper(method) + "'"
		// Single quote inside is shell-escaped as '\''.
		quoted = strings.ReplaceAll(quoted, "GET'ID", `GET'\''ID`)
		if !strings.Contains(pack.ReplayScript, quoted) {
			t.Errorf("method %q not shell-quoted, want %q in:\n%s",
				method, quoted, pack.ReplayScript)
		}
	}
}

// A GraphQL delete (POST mutation, no WriteEvidence, caller
// forgot WritesUsed) is still a delete everywhere: title
// verb, writes attestation, state-changing replay warning,
// credential/marker-free GraphQL body, and reproduction
// text that does not describe a mere read. Same for a
// bare DELETE without write evidence.
func TestHardening20261219GraphQLDeleteTitleAndWarning(t *testing.T) {
	in, marker := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.WritesUsed = false
	in.Write = nil
	for _, ex := range []*models.Exchange{
		&in.Baseline, &in.First.Exchange, &in.Second.Exchange,
	} {
		ex.Method = "POST"
		ex.URL = "http://127.0.0.1:8888/graphql?accessToken=tok-secret-2"
	}
	in.First.Exchange.RequestBody = `{"query":"mutation { deleteNote(id: 1) }",` +
		`"variables":{"note":"` + marker + `","accessToken":"gql-secret-2"}}`
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets20261219(t, pack, marker, "tok-secret-2", "gql-secret-2")
	for name, artefact := range artefacts20261219(t, pack) {
		if name != "script" &&
			!strings.Contains(artefact, "bob deleted alice") {
			t.Errorf("%s does not title the GraphQL delete as a delete", name)
		}
	}
	if pack.Contract.Safety.WritesExcluded {
		t.Error("GraphQL delete pack attests writes_excluded")
	}
	if !strings.Contains(pack.ReplayScript, "WARNING: this replays a state-changing") {
		t.Errorf("GraphQL delete replay lacks state-changing warning:\n%s",
			pack.ReplayScript)
	}
	for name, artefact := range map[string]string{"md": pack.Markdown, "html": pack.HTML} {
		if strings.Contains(artefact, "returns the owner's object") {
			t.Errorf("%s reproduction text describes a delete as a read", name)
		}
	}

	in2, _ := confirmedInput(t)
	in2.Decision.Class = oracle.ClassObjectDelete
	in2.Write = nil
	in2.First.Exchange.Method = "DELETE"
	in2.Second.Exchange.Method = "DELETE"
	pack2, err := Build(in2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack2.ReplayScript, "WARNING: this replays a state-changing") {
		t.Errorf("DELETE replay without write evidence lacks warning:\n%s",
			pack2.ReplayScript)
	}
}

// Class/mapping consistency: a function-level decision
// without Function detail is still BFLA (API5/CWE-863,
// function remediation, BFLA SARIF), and Function detail
// attached to a non-function class is refused rather
// than shipped with a contradictory title/mapping.
func TestHardening20261219FunctionClassMapping(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassFunctionLevel
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Contract.Finding.OWASP != "API5:2023" ||
		pack.Contract.Finding.CWE != "CWE-863" {
		t.Errorf("function-level mapping = %s %s, want API5:2023 CWE-863",
			pack.Contract.Finding.OWASP, pack.Contract.Finding.CWE)
	}
	if !strings.Contains(pack.Contract.Remediation, "function-level authorization") {
		t.Errorf("function-level pack carries object-level remediation: %q",
			pack.Contract.Remediation)
	}
	sarif := artefacts20261219(t, pack)["sarif"]
	if !strings.Contains(sarif, `"BFLA-`) ||
		!strings.Contains(sarif, "Broken function level authorization") {
		t.Errorf("function-level SARIF mislabelled:\n%s", sarif)
	}

	in2, _ := confirmedInput(t)
	in2.Decision.Class = oracle.ClassObjectDelete
	in2.Function = &FunctionEvidence{
		AdminLabel: "admin", LowLabel: "bob",
		ProofKind: "canary_marker", ProofHash: in2.Decision.MarkerHash,
	}
	if _, err := Build(in2); err == nil {
		t.Error("Function evidence on an object_delete decision produced a pack")
	}
}
