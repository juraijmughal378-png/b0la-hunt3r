package evidence

// Multi-leg replay tests (2026-12-24, Week 4 gap 2).

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func TestMultiLegReplayReadPack(t *testing.T) {
	in, marker := confirmedInput(t)
	unauth := replay.Result{Exchange: models.Exchange{
		Method: "GET", URL: in.First.Exchange.URL, Status: 401,
	}}
	in.Unauthenticated = &unauth
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	for _, want := range []string{
		"leg 1: owner baseline",
		"B0LA_OWNER_AUTH",
		"leg 2: cross-identity run 1",
		"leg 3: cross-identity run 2",
		"leg 4: unauthenticated control",
		"# recorded status at capture: 401",
		"Authorization: $B0LA_ACCESSED_AS_AUTH",
		"Authorization: $B0LA_OWNER_AUTH",
		`-H "Authorization:"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("multi-leg script missing %q:\n%s", want, s)
		}
	}
	if strings.Count(s, "curl -sS") != 4 {
		t.Errorf("want 4 curl legs, got %d:\n%s", strings.Count(s, "curl -sS"), s)
	}
	// Owner leg must be opt-in, accessed auth required.
	if !strings.Contains(s, `if [ -n "${B0LA_OWNER_AUTH:-}" ]`) {
		t.Errorf("owner leg not env-guarded:\n%s", s)
	}
	if strings.Contains(s, marker) || strings.Contains(s, "bob-token") {
		t.Errorf("secret leaked into script:\n%s", s)
	}
	// Order: baseline before run1 before run2 before control.
	idx := func(sub string) int { return strings.Index(s, sub) }
	if !(idx("leg 1") < idx("leg 2") && idx("leg 2") < idx("leg 3") && idx("leg 3") < idx("leg 4")) {
		t.Errorf("legs out of order:\n%s", s)
	}
	if !strings.Contains(pack.Markdown, "B0LA_OWNER_AUTH") {
		t.Errorf("markdown does not document owner leg:\n%s", pack.Markdown)
	}
}

func TestMultiLegReplayWritePackSingleAutoLeg(t *testing.T) {
	pack, _ := buildWritePack(t)
	s := pack.ReplayScript
	// Exactly one accessed curl auto-runs; reproduction
	// and any repeat of the state change are comments.
	if strings.Count(s, "Authorization: $B0LA_ACCESSED_AS_AUTH") != 1 {
		t.Errorf("write pack must auto-replay exactly one accessed leg:\n%s", s)
	}
	if !strings.Contains(s, "not auto-replayed") {
		t.Errorf("write pack must explain skipped reproduction leg:\n%s", s)
	}
	if !strings.Contains(s, "# WARNING: this replays a state-changing write") {
		t.Errorf("write warning missing:\n%s", s)
	}
}

func TestMultiLegReplayNoUnauthNoLeg4(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack.ReplayScript, "leg 4") {
		t.Errorf("uncaptured control leg invented:\n%s", pack.ReplayScript)
	}
	if strings.Count(pack.ReplayScript, "curl -sS") != 3 {
		t.Errorf("want 3 curl legs (owner+run1+run2):\n%s", pack.ReplayScript)
	}
}

func TestMultiLegReplayStateChangingBaselineNotAutoRun(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Baseline.Method = "DELETE"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	// The preamble still CR/LF-checks the optional var;
	// what must not appear is a leg sending it.
	if strings.Contains(s, "Authorization: $B0LA_OWNER_AUTH") {
		t.Errorf("state-changing baseline auto-run:\n%s", s)
	}
	if !strings.Contains(s, "owner baseline) not auto-replayed") {
		t.Errorf("skipped baseline not explained:\n%s", s)
	}
}

func TestMultiLegReplayShellSyntax(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh available")
	}
	in, _ := confirmedInput(t)
	unauth := replay.Result{Exchange: models.Exchange{
		Method: "POST", URL: in.First.Exchange.URL, Status: 403,
		RequestBody: `{"query":"{ document(id: \"1\") { id } }"}`,
	}}
	in.Unauthenticated = &unauth
	// Hostile body/URL spellings must stay quoted data.
	in.First.Exchange.RequestBody = `'; rm -rf /; echo '`
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.sh")
	if err := os.WriteFile(path, []byte(pack.ReplayScript), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sh, "-n", path).CombinedOutput()
	if err != nil {
		t.Fatalf("sh -n failed: %v\n%s\nscript:\n%s", err, out, pack.ReplayScript)
	}
	if strings.Contains(pack.ReplayScript, "\nrm -rf") {
		t.Errorf("body broke out of quoting:\n%s", pack.ReplayScript)
	}
}

func TestMultiLegReplayGraphQLBodyPreserved(t *testing.T) {
	in, _ := confirmedInput(t)
	body := `{"query":"query($id: ID!) { document(id: $id) { id } }","variables":{"id":"1"}}`
	in.First.Exchange.Method = "POST"
	in.Second.Exchange.Method = "POST"
	in.First.Exchange.RequestBody = body
	in.Second.Exchange.RequestBody = body
	in.Decision.Class = oracle.ClassObjectRead
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(pack.ReplayScript, "--data") != 2 {
		t.Errorf("both GraphQL runs must carry the body:\n%s", pack.ReplayScript)
	}
}

func TestMultiLegFunctionReplay(t *testing.T) {
	private := "admin-only-" + "private-value"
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
		Decision: d, Baseline: ex("admin"),
		First:  replay.Result{Exchange: ex("bob")},
		Second: replay.Result{Exchange: ex("bob")},
		Function: &FunctionEvidence{
			AdminLabel: "admin", LowLabel: "bob",
			ProofKind: "private_value", ProofHash: hashOf(private),
			Legs: []FunctionLeg{
				{Name: "Admin baseline", Identity: "admin", Method: "GET",
					URL: "http://127.0.0.1:8888/admin/users", Status: 200},
				{Name: "Unauthenticated", Identity: "unauthenticated", Method: "GET",
					URL: "http://127.0.0.1:8888/admin/users", Status: 401},
			},
			RedactValues: []string{private},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	for _, want := range []string{
		"leg 1: admin baseline", "B0LA_ADMIN_AUTH",
		"leg 2: low-privilege run 1", "leg 3: low-privilege run 2",
		"leg 4: unauthenticated control",
		"# recorded status at capture: 401",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("function multi-leg script missing %q:\n%s", want, s)
		}
	}
	if strings.Count(s, "curl -sS") != 4 {
		t.Errorf("want 4 curl legs:\n%s", s)
	}
	if strings.Contains(s, private) {
		t.Errorf("private value leaked:\n%s", s)
	}
}
