package evidence

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Schema v2 evidence packs (2026-12-23, Week 4 oracle
// audit gaps 3/4 + section 2): private-value proof binds
// a pack by hash, write/cleanup is machine-readable, the
// actual reproduction count and generated-at are recorded.

const privateProofValue = "alice-private-email-7f3@example.test"

// privateValueInput is a reportable private-value finding
// whose decision carries NO marker hash — the shape that
// used to error with "private-value-only proof cannot
// bind a pack yet". The raw value rides in the bodies,
// the URL, the request body and the reason, so every
// artefact's redaction is exercised.
func privateValueInput() Input {
	ex := func(label string) models.Exchange {
		return models.Exchange{
			IdentityLabel: label, Method: "GET",
			URL:          "https://api.example.test/users/42?note=" + privateProofValue,
			Status:       200,
			RequestBody:  `{"note":"` + privateProofValue + `"}`,
			ResponseBody: `{"id":42,"email":"` + privateProofValue + `"}`,
		}
	}
	return Input{
		Decision: oracle.Decision{
			Verdict: oracle.Confirmed, Rule: oracle.RulePrivateValue,
			Class: oracle.ClassObjectRead, OwnerLabel: "alice", AccessedAs: "bob",
			Field: "email", Reportable: true, Reproductions: 2,
			Reason: "bob received alice's private value " + privateProofValue,
		},
		Baseline:     ex("alice"),
		First:        replay.Result{Exchange: ex("bob")},
		Second:       replay.Result{Exchange: ex("bob")},
		PrivateValue: &PrivateValueEvidence{Field: "email", Value: privateProofValue},
		GeneratedAt:  time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC),
	}
}

func assertRawAbsent(t *testing.T, pack Pack, raw string) {
	t.Helper()
	sarif, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	for name, artefact := range map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown,
		"html": pack.HTML, "script": pack.ReplayScript, "sarif": string(sarif),
	} {
		if strings.Contains(artefact, raw) {
			t.Errorf("raw proof value leaked into %s", name)
		}
	}
}

func TestBuildPrivateValueOnlyProofBindsPack(t *testing.T) {
	pack, err := Build(privateValueInput())
	if err != nil {
		t.Fatalf("private-value-only proof must bind a pack: %v", err)
	}
	c := pack.Contract
	if c.SchemaVersion != proofcontract.SchemaVersion {
		t.Fatalf("schema_version = %d, want %d", c.SchemaVersion, proofcontract.SchemaVersion)
	}
	if c.Proof == nil || c.Proof.Kind != proofcontract.ProofKindPrivateValue ||
		c.Proof.Field != "email" || c.Proof.ValueSHA256 != hashOf(privateProofValue) {
		t.Fatalf("proof binding wrong: %+v", c.Proof)
	}
	if c.Canary.MarkerSHA256 != c.Proof.ValueSHA256 {
		t.Fatal("legacy canary slot must carry the same binding hash")
	}
	if res := proofcontract.Validate(c); !res.Valid {
		t.Fatalf("pack invalid: %v", res.Problems)
	}
	parsed, err := proofcontract.Parse(pack.ContractJSON)
	if err != nil || !proofcontract.Validate(parsed).Valid {
		t.Fatalf("round-trip failed: %v", err)
	}
	assertRawAbsent(t, pack, privateProofValue)
	for _, want := range []string{
		"Private-value proof SHA-256: `" + hashOf(privateProofValue) + "`",
		"owner field: email",
		"| Leg | Request | Status | Private value present |",
		"- Generated at: 2026-12-23T10:00:00Z",
	} {
		if !strings.Contains(pack.Markdown, want) {
			t.Errorf("markdown missing %q:\n%s", want, pack.Markdown)
		}
	}
	if strings.Contains(pack.Markdown, "Canary marker SHA-256") {
		t.Error("private-value pack must not be labelled as canary proof")
	}
	if !strings.Contains(pack.HTML, "Private-value proof SHA-256") {
		t.Error("html proof label wrong")
	}
	sarif, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"proofKind": "private_value"`, `"proofField": "email"`,
		`"generatedAt": "2026-12-23T10:00:00Z"`} {
		if !strings.Contains(string(sarif), want) {
			t.Errorf("sarif missing %s", want)
		}
	}
}

// The oracle already hashes the private value into
// MarkerHash; Build must label that binding private_value
// (from the rule + field) even without the raw value.
func TestBuildPrivateValueFromOracleDecision(t *testing.T) {
	body := `{"id":42,"email":"` + privateProofValue + `"}`
	judge := func() oracle.Decision {
		return oracle.Judge(oracle.Input{
			OwnerLabel: "alice", AccessedAs: "bob",
			PrivateValues: []oracle.PrivateValue{{Field: "email", Value: privateProofValue}},
			Replay: replay.Result{
				AccessedAs: "bob",
				Exchange: models.Exchange{
					IdentityLabel: "bob", Method: "GET",
					URL: "https://api.example.test/users/42", Status: 200,
					ResponseBody: body,
				},
			},
		})
	}
	decision := oracle.ConfirmTwice(judge(), judge())
	if !decision.Reportable || decision.Rule != oracle.RulePrivateValue {
		t.Fatalf("setup decision wrong: %+v", decision)
	}
	ex := func(label string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			URL: "https://api.example.test/users/42", Status: 200, ResponseBody: body}
	}
	pack, err := Build(Input{
		Decision: decision, Baseline: ex("alice"),
		First:  replay.Result{Exchange: ex("bob")},
		Second: replay.Result{Exchange: ex("bob")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if pack.Contract.Proof == nil ||
		pack.Contract.Proof.Kind != proofcontract.ProofKindPrivateValue ||
		pack.Contract.Proof.Field != "email" ||
		pack.Contract.Proof.ValueSHA256 != hashOf(privateProofValue) {
		t.Fatalf("oracle private proof mislabelled: %+v", pack.Contract.Proof)
	}
	assertRawAbsent(t, pack, privateProofValue)
}

func TestBuildPrivateValueRefusals(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Input)
		want   string
	}{
		{"hash mismatch", func(in *Input) {
			in.Decision.MarkerHash = strings.Repeat("f", 64)
		}, "does not hash to"},
		{"too short to be distinctive", func(in *Input) {
			in.PrivateValue.Value = "short"
		}, "distinctiveness minimum"},
		{"field disagreement", func(in *Input) {
			in.PrivateValue.Field = "phone"
		}, "disagrees with the decision field"},
		{"no field anywhere", func(in *Input) {
			in.Decision.Field = ""
			in.PrivateValue.Field = ""
		}, "must name the owner field"},
		{"no hash and no value", func(in *Input) {
			in.PrivateValue = nil
		}, "must name the owner field|requires a private-value"},
		{"private proof on canary decision", func(in *Input) {
			in.Decision.Rule = oracle.RuleCanaryMarker
			in.Decision.MarkerHash = strings.Repeat("a", 64)
		}, "refusing to mislabel"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := privateValueInput()
			tc.mutate(&in)
			_, err := Build(in)
			if err == nil {
				t.Fatal("must be refused")
			}
			matched := false
			for _, want := range strings.Split(tc.want, "|") {
				if strings.Contains(err.Error(), want) {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("error %q missing %q", err, tc.want)
			}
			if strings.Contains(err.Error(), privateProofValue) {
				t.Fatalf("error echoes raw private value: %v", err)
			}
		})
	}
	// No field is needed in the error above when the
	// field is known but neither hash nor value exists.
	in := privateValueInput()
	in.PrivateValue = nil
	if _, err := Build(in); err == nil ||
		!strings.Contains(err.Error(), "requires a private-value proof hash") {
		t.Fatalf("field-known/no-proof error wrong: %v", err)
	}
}

func TestBuildWriteRecordInContract(t *testing.T) {
	pack, _ := buildWritePack(t)
	w := pack.Contract.Write
	if w == nil {
		t.Fatal("write/delete pack must carry the contract write record")
	}
	if w.Method != "DELETE" || w.PreStateSHA256 != strings.Repeat("a", 64) ||
		w.PostStateSHA256 != strings.Repeat("b", 64) || w.PreStatus != 200 ||
		w.PostStatus != 404 || !w.CleanupVerified ||
		w.CleanupDetail != "canary object re-planted and owner read verified" {
		t.Fatalf("write record wrong: %+v", w)
	}
	if !strings.Contains(string(pack.ContractJSON), `"cleanup_verified": true`) {
		t.Fatal("contract JSON must record cleanup verification")
	}
	parsed, err := proofcontract.Parse(pack.ContractJSON)
	if err != nil || !proofcontract.Validate(parsed).Valid {
		t.Fatalf("write pack round-trip failed: %v", err)
	}
	sarif, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sarif), `"cleanupVerified": true`) {
		t.Fatal("sarif must carry cleanup outcome")
	}

	// Unverified cleanup is recorded explicitly, and a
	// write record beside read-shaped exchanges still
	// admits its method in the safety section.
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.Write = &WriteEvidence{
		Method: "DELETE", PreStateHash: strings.Repeat("a", 64),
		PostStateHash: strings.Repeat("b", 64), PreStatus: 200, PostStatus: 404,
		CleanupVerified: false, CleanupDetail: "restore not verified",
	}
	pack, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Contract.Write == nil || pack.Contract.Write.CleanupVerified {
		t.Fatalf("unverified cleanup not recorded: %+v", pack.Contract.Write)
	}
	if !strings.Contains(string(pack.ContractJSON), `"cleanup_verified": false`) {
		t.Fatal("cleanup_verified false must be explicit in JSON")
	}
	if pack.Contract.Safety.WritesExcluded {
		t.Fatal("write record must not attest writes_excluded")
	}
	found := false
	for _, m := range pack.Contract.Safety.Methods {
		found = found || m == "DELETE"
	}
	if !found {
		t.Fatalf("safety.methods must admit DELETE: %v", pack.Contract.Safety.Methods)
	}
}

func TestBuildReproductionCountAndGeneratedAt(t *testing.T) {
	// Decision count above the minimum is recorded as-is.
	in, _ := confirmedInput(t)
	in.Decision.Reproductions = 4
	in.GeneratedAt = time.Date(2026, 12, 23, 15, 30, 0, 0,
		time.FixedZone("PKT", 5*60*60))
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Contract.Reproduction.Runs != 4 {
		t.Fatalf("runs = %d, want actual 4", pack.Contract.Reproduction.Runs)
	}
	if !strings.Contains(pack.Markdown, "- Reproductions: 4 ") {
		t.Fatal("markdown must show the actual count")
	}
	// Injected clock is converted to UTC.
	if pack.Contract.GeneratedAt != "2026-12-23T10:30:00Z" {
		t.Fatalf("generated_at = %q, want UTC conversion", pack.Contract.GeneratedAt)
	}
	if pack.Contract.Proof == nil ||
		pack.Contract.Proof.Kind != proofcontract.ProofKindCanaryMarker {
		t.Fatalf("canary pack proof kind wrong: %+v", pack.Contract.Proof)
	}

	// Caller-supplied larger count wins; understating is refused.
	in.Reproductions = 7
	pack, err = Build(in)
	if err != nil || pack.Contract.Reproduction.Runs != 7 {
		t.Fatalf("caller count not recorded: %v %+v", err, pack.Contract.Reproduction)
	}
	in.Reproductions = 3
	if _, err := Build(in); err == nil ||
		!strings.Contains(err.Error(), "understates") {
		t.Fatalf("understated count must be refused: %v", err)
	}

	// Zero clock stamps a real, parseable UTC time.
	in.Reproductions = 0
	in.GeneratedAt = time.Time{}
	pack, err = Build(in)
	if err != nil {
		t.Fatal(err)
	}
	stamp, err := time.Parse(time.RFC3339, pack.Contract.GeneratedAt)
	if err != nil || stamp.Location() != time.UTC {
		t.Fatalf("generated_at %q not UTC RFC3339: %v", pack.Contract.GeneratedAt, err)
	}
	if time.Since(stamp) > time.Minute || time.Until(stamp) > time.Minute {
		t.Fatalf("generated_at %q is not ~now", pack.Contract.GeneratedAt)
	}
}

// Tampering with the new sections after generation is
// caught by Parse+Validate on the shipped bytes.
func TestBuildV2PackTamperDetected(t *testing.T) {
	pack, err := Build(privateValueInput())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(pack.ContractJSON, &doc); err != nil {
		t.Fatal(err)
	}
	proof := doc["proof"].(map[string]any)
	proof["value_sha256"] = strings.Repeat("0", 64)
	raw, _ := json.Marshal(doc)
	parsed, err := proofcontract.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if proofcontract.Validate(parsed).Valid {
		t.Fatal("tampered proof hash must fail validation")
	}

	doc["proof"].(map[string]any)["value_sha256"] = hashOf(privateProofValue)
	doc["reproduction"].(map[string]any)["runs"] = float64(1)
	raw, _ = json.Marshal(doc)
	parsed, err = proofcontract.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if proofcontract.Validate(parsed).Valid {
		t.Fatal("runs downgraded below 2 must fail validation")
	}

	doc["reproduction"].(map[string]any)["runs"] = float64(2)
	doc["schema_version"] = float64(1)
	raw, _ = json.Marshal(doc)
	parsed, err = proofcontract.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if proofcontract.Validate(parsed).Valid {
		t.Fatal("v2 pack relabelled v1 must fail validation")
	}
}

// PrivateValue supplied beside function evidence binds
// by hash too, and a disagreeing hash is refused.
func TestBuildFunctionPrivateValueBinding(t *testing.T) {
	in := privateValueInput()
	in.Decision.Class = oracle.ClassFunctionLevel
	in.Decision.Rule = "function_privileged_proof"
	// AdminLabel is the decision owner identity (lane M
	// 2026-12-25: Build refuses function labels that
	// disagree with the decision identities).
	in.Function = &FunctionEvidence{
		AdminLabel: "alice", LowLabel: "bob",
		ProofKind: "private_value",
		Legs: []FunctionLeg{
			{Name: "Admin", Identity: "alice", Method: "GET",
				URL: "https://api.example.test/admin", Status: 200, ProofPresent: "yes"},
			{Name: "Low", Identity: "bob", Method: "GET",
				URL: "https://api.example.test/admin", Status: 200, ProofPresent: "yes"},
		},
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if pack.Contract.Proof == nil || pack.Contract.Proof.Field != "email" ||
		pack.Contract.Proof.ValueSHA256 != hashOf(privateProofValue) {
		t.Fatalf("function private proof binding wrong: %+v", pack.Contract.Proof)
	}
	assertRawAbsent(t, pack, privateProofValue)
	in.Function.ProofHash = strings.Repeat("f", 64)
	if _, err := Build(in); err == nil ||
		!strings.Contains(err.Error(), "refusing to re-bind") {
		t.Fatalf("disagreeing function proof hash must be refused: %v", err)
	}
}
