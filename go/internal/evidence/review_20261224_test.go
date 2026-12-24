package evidence

// Adversarial review lane E (2026-12-24): replay /
// proofcontract surface. Each test pins a hole that
// reproduced against the morning's multi-leg script
// or run-timestamp wiring before the fix.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// A POST GraphQL mutation classed as a read must warn
// as state-changing and auto-run exactly one leg: the
// owner baseline, reproduction and unauthenticated
// legs are the same mutation and must not re-fire.
func TestReviewPostMutationClassedReadSingleLeg(t *testing.T) {
	in, _ := confirmedInput(t)
	mutation := `{"query":"mutation { deleteDocument(id: \"1\") { id } }"}`
	for _, ex := range []*models.Exchange{
		&in.Baseline, &in.First.Exchange, &in.Second.Exchange,
	} {
		ex.Method = "POST"
		ex.RequestBody = mutation
	}
	in.Decision.Class = oracle.ClassObjectRead
	unauth := replay.Result{Exchange: models.Exchange{
		Method: "POST", URL: in.First.Exchange.URL, Status: 401,
		RequestBody: mutation,
	}}
	in.Unauthenticated = &unauth
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	if !strings.Contains(s, "# WARNING: this replays a state-changing") {
		t.Errorf("POST mutation classed read carries no warning:\n%s", s)
	}
	if strings.Count(s, "curl -sS") != 1 {
		t.Errorf("want exactly 1 auto-run leg, got %d:\n%s",
			strings.Count(s, "curl -sS"), s)
	}
	if strings.Contains(s, "B0LA_OWNER_AUTH\"") {
		t.Errorf("owner mutation leg auto-runs:\n%s", s)
	}
}

// The unicode-escaped spelling is the same mutation
// once the server JSON-decodes it; a genuine GraphQL
// query over POST stays replayable on every leg.
func TestReviewGraphQLQueryVsEscapedMutation(t *testing.T) {
	in, _ := confirmedInput(t)
	query := `{"query":"query { document(id: \"1\") { id } }"}`
	in.First.Exchange.Method = "POST"
	in.Second.Exchange.Method = "POST"
	in.First.Exchange.RequestBody = query
	in.Second.Exchange.RequestBody = query
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(pack.ReplayScript, "curl -sS") != 3 {
		t.Errorf("GraphQL query legs must replay:\n%s", pack.ReplayScript)
	}

	in2, _ := confirmedInput(t)
	escaped := `{"query":"\u006dutation { deleteDocument(id: \"1\") { id } }"}`
	in2.First.Exchange.Method = "POST"
	in2.Second.Exchange.Method = "POST"
	in2.First.Exchange.RequestBody = escaped
	in2.Second.Exchange.RequestBody = escaped
	pack2, err := Build(in2)
	if err != nil {
		t.Fatal(err)
	}
	// Owner GET baseline + run 1 only; run 2 is a
	// mutation and must not auto-replay.
	if strings.Count(pack2.ReplayScript, "curl -sS") != 2 {
		t.Errorf("escaped mutation reproduction auto-runs:\n%s",
			pack2.ReplayScript)
	}
	if !strings.Contains(pack2.ReplayScript, "# WARNING:") {
		t.Errorf("escaped mutation carries no warning:\n%s", pack2.ReplayScript)
	}
}

// _method tunnels turn a safe verb into a write on
// the control/reproduction legs.
func TestReviewMethodTunnelLegsBlocked(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Second.Exchange.URL += "?_method=DELETE"
	unauth := replay.Result{Exchange: models.Exchange{
		Method: "GET", Status: 401,
		URL: in.First.Exchange.URL + "?_method=DELETE",
	}}
	in.Unauthenticated = &unauth
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	if strings.Count(s, "curl -sS") != 2 { // owner + run 1
		t.Errorf("_method tunnel leg auto-runs:\n%s", s)
	}
	if strings.Contains(s, "_method=DELETE") {
		t.Errorf("tunnel URL emitted as a curl leg:\n%s", s)
	}
}

// Control/baseline legs outside the proof contract
// must not steer credentials or curl itself: foreign
// origin, file:// and dash-led URLs are comments.
func TestReviewForeignOriginAndProtocolLegsBlocked(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Baseline.URL = "http://evil.example/api/notes/1"
	unauth := replay.Result{Exchange: models.Exchange{
		Method: "GET", URL: "file:///etc/passwd", Status: 401,
	}}
	in.Unauthenticated = &unauth
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	if strings.Contains(s, "evil.example") ||
		strings.Contains(s, "Authorization: $B0LA_OWNER_AUTH") {
		t.Errorf("owner credential steered to foreign origin:\n%s", s)
	}
	if strings.Contains(s, "file:///etc/passwd") {
		t.Errorf("file:// control leg emitted:\n%s", s)
	}

	in2, _ := confirmedInput(t)
	unauth2 := replay.Result{Exchange: models.Exchange{
		Method: "GET", URL: "--upload-file=/etc/passwd", Status: 401,
	}}
	in2.Unauthenticated = &unauth2
	pack2, err := Build(in2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack2.ReplayScript, "--upload-file") {
		t.Errorf("dash-led control URL emitted:\n%s", pack2.ReplayScript)
	}
}

// Body @file must be data, not a local-file read;
// the URL sits behind --; curl ignores ~/.curlrc.
func TestReviewDataRawAndCurlrcIsolation(t *testing.T) {
	in, _ := confirmedInput(t)
	in.First.Exchange.Method = "POST"
	in.First.Exchange.RequestBody = "@/etc/passwd"
	in.Second.Exchange.Method = "POST"
	in.Second.Exchange.RequestBody = "@/etc/passwd"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	s := pack.ReplayScript
	if !strings.Contains(s, "--data-raw '@/etc/passwd'") {
		t.Errorf("body not sent with --data-raw:\n%s", s)
	}
	if strings.Contains(s, "--data '@/etc/passwd'") {
		t.Errorf("plain --data @file would read a local file:\n%s", s)
	}
	if !strings.Contains(s, "command curl -q") {
		t.Errorf("curlrc not disabled:\n%s", s)
	}
	if !strings.Contains(s, "-- 'http") {
		t.Errorf("URL not behind --:\n%s", s)
	}
}

// A sessionid on a control-leg URL is credential
// material and must be redacted in the script.
func TestReviewSessionIDParamRedacted(t *testing.T) {
	in, _ := confirmedInput(t)
	unauth := replay.Result{Exchange: models.Exchange{
		Method: "GET", Status: 401,
		URL: in.First.Exchange.URL + "?sessionid=sekrit-session-value",
	}}
	in.Unauthenticated = &unauth
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(pack.ReplayScript, "sekrit-session-value") {
		t.Errorf("sessionid leaked into script:\n%s", pack.ReplayScript)
	}
}

// Function legs: name alone must not route the admin
// credential, and an admin leg with a captured body
// on run 1 is not replayed body-less.
func TestReviewAdminLegIdentityAndBody(t *testing.T) {
	build := func(adminIdentity, firstBody string) Pack {
		private := "admin-only-" + "private-value"
		d := oracle.Decision{
			Verdict: oracle.Confirmed, Rule: "function_privileged_proof",
			Class: oracle.ClassFunctionLevel, OwnerLabel: "admin",
			AccessedAs: "bob", Reportable: true, Reproductions: 2,
			Reason: "bob received the privileged proof value",
		}
		ex := func(label string) models.Exchange {
			return models.Exchange{IdentityLabel: label, Method: "GET",
				URL: "http://127.0.0.1:8888/admin/users", Status: 200,
				RequestBody: firstBody}
		}
		pack, err := Build(Input{
			Decision: d, Baseline: ex("admin"),
			First:  replay.Result{Exchange: ex("bob")},
			Second: replay.Result{Exchange: ex("bob")},
			Function: &FunctionEvidence{
				AdminLabel: "admin", LowLabel: "bob",
				ProofKind: "private_value", ProofHash: hashOf(private),
				Legs: []FunctionLeg{
					{Name: "Admin baseline", Identity: adminIdentity,
						Method: "GET", Status: 200,
						URL: "http://127.0.0.1:8888/admin/users"},
					{Name: "Unauthenticated", Identity: "unauthenticated",
						Method: "GET", Status: 401,
						URL: "http://127.0.0.1:8888/admin/users"},
				},
				RedactValues: []string{private},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return pack
	}
	if s := build("bob", "").ReplayScript; strings.Contains(
		s, "Authorization: $B0LA_ADMIN_AUTH") {
		t.Errorf("admin credential routed by leg name alone:\n%s", s)
	}
	if s := build("admin", `{"query":"query { users { id } }"}`).
		ReplayScript; strings.Contains(s, "Authorization: $B0LA_ADMIN_AUTH") {
		t.Errorf("admin leg replayed without its captured body:\n%s", s)
	}
}

// One leg's transport failure must not abort the
// remaining legs under set -e (curl -i exits 0 on
// HTTP error statuses, but a refused connection
// exits non-zero). Since lane AH the script still
// runs every leg but exits 1: a replay that never
// reached the target is not a successful replay.
func TestReviewTransportFailureContinues(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh available")
	}
	in, _ := confirmedInput(t)
	dead := "http://127.0.0.1:1/api/notes/1"
	in.Baseline.URL = dead
	in.First.Exchange.URL = dead
	in.Second.Exchange.URL = dead
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "replay.sh")
	if err := os.WriteFile(path, []byte(pack.ReplayScript), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, path)
	cmd.Env = append(os.Environ(), "B0LA_ACCESSED_AS_AUTH=Bearer x")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("script exited 0 though every leg failed transport:\n%s", out)
	}
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
		t.Fatalf("want exit 1 after transport failures, got %v:\n%s", err, out)
	}
	for _, want := range []string{
		"leg 2: cross-identity run 1",
		"leg 3: cross-identity run 2",
		"warning: leg failed with curl exit",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

// Fractional-second truncation must not manufacture
// order or hide a run after generation.
func TestReviewRunTimestampFractionalTruncation(t *testing.T) {
	gen := time.Date(2026, 12, 24, 10, 5, 0, 100_000_000, time.UTC)
	base := time.Date(2026, 12, 24, 10, 0, 0, 900_000_000, time.UTC)
	cases := map[string][]time.Time{
		"out of order within one second": {
			base, base.Add(-800 * time.Millisecond)},
		"after generation within one second": {
			base, gen.Add(800 * time.Millisecond)},
	}
	for name, stamps := range cases {
		in, _ := confirmedInput(t)
		in.GeneratedAt = gen
		in.RunTimestamps = stamps
		if _, err := Build(in); err == nil {
			t.Errorf("%s: Build accepted", name)
		}
	}
}

// Run timestamps without generated_at have no anchor
// for the future-run check and must not validate.
func TestReviewRunTimestampsRequireGeneratedAt(t *testing.T) {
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
	contract := pack.Contract
	contract.GeneratedAt = ""
	contract.Reproduction.RunTimestamps = []string{
		"2999-01-01T00:00:00Z", "2999-01-01T00:01:00Z",
	}
	if res := proofcontract.Validate(contract); res.Valid {
		t.Fatalf("future stamps without generated_at accepted: %v",
			res.Problems)
	}
}
