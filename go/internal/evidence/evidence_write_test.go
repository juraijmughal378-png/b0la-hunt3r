package evidence

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// A write/delete finding must never be titled as a mere
// read: the title verb follows the oracle finding class.
func TestBuildTitlePerFindingClass(t *testing.T) {
	cases := []struct {
		class  oracle.Class
		method string
		verb   string
		title  string
	}{
		{oracle.ClassObjectDelete, "DELETE", "deleted",
			"BOLA: bob deleted alice's private object"},
		{oracle.ClassObjectWrite, "PATCH", "modified",
			"BOLA: bob modified alice's private object"},
		{oracle.ClassStateTransition, "POST", "transitioned state of",
			"BOLA: bob transitioned state of alice's private object"},
		{oracle.ClassObjectRead, "GET", "accessed",
			"BOLA: bob accessed alice's private object"},
	}
	for _, tc := range cases {
		t.Run(string(tc.class), func(t *testing.T) {
			in, _ := confirmedInput(t)
			in.Decision.Class = tc.class
			// Recorded legs must show the verb the
			// class names (lane H).
			in.First.Exchange.Method = tc.method
			in.Second.Exchange.Method = tc.method
			pack, err := Build(in)
			if err != nil {
				t.Fatal(err)
			}
			if pack.Contract.Finding.Title != tc.title {
				t.Fatalf("title = %q, want %q", pack.Contract.Finding.Title, tc.title)
			}
			if !strings.Contains(pack.Markdown, "# "+tc.title+"\n") {
				t.Fatalf("markdown heading does not carry title %q:\n%s", tc.title, pack.Markdown)
			}
			if !strings.Contains(string(pack.ContractJSON), tc.title) {
				t.Fatalf("contract JSON does not carry title %q", tc.title)
			}
			// A destructive class must not be softened to a read.
			if tc.class != oracle.ClassObjectRead &&
				strings.Contains(pack.Contract.Finding.Title, "accessed") {
				t.Fatalf("%s title understates the finding: %q", tc.class, pack.Contract.Finding.Title)
			}
		})
	}
}

// buildWritePack returns a delete-class pack carrying
// state-verification evidence, plus the raw canary marker
// (which must appear in no artefact).
func buildWritePack(t *testing.T) (Pack, string) {
	t.Helper()
	in, marker := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectDelete
	in.WritesUsed = true
	in.First.Exchange.Method = "DELETE"
	in.Second.Exchange.Method = "DELETE"
	in.Write = &WriteEvidence{
		Method:          "DELETE",
		PreStateHash:    strings.Repeat("a", 64),
		PostStateHash:   strings.Repeat("b", 64),
		PreStatus:       200,
		PostStatus:      404,
		CleanupVerified: true,
		CleanupDetail:   "canary object re-planted and owner read verified",
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	return pack, marker
}

// The state-verification section and the destructive
// replay-script warning belong to write packs only; a
// read pack must carry neither.
func TestBuildWriteEvidenceSectionAndScriptWarning(t *testing.T) {
	writePack, _ := buildWritePack(t)

	for _, want := range []string{
		"## State verification (write/delete)",
		"Write replayed as bob: DELETE",
		"Owner pre-state: status 200, canonical hash `" + strings.Repeat("a", 64) + "`",
		"Owner post-state: status 404, canonical hash `" + strings.Repeat("b", 64) + "`",
		"Cleanup verified: true — canary object re-planted and owner read verified",
		"- Finding class: object_delete",
	} {
		if !strings.Contains(writePack.Markdown, want) {
			t.Errorf("write markdown missing %q:\n%s", want, writePack.Markdown)
		}
	}
	if strings.Contains(writePack.Markdown, "cleanup was not verified") {
		t.Errorf("verified cleanup must not warn:\n%s", writePack.Markdown)
	}
	for _, want := range []string{
		"# WARNING: this replays a state-changing write against the canary",
		"# object. Re-plant the canary first and restore/clean up after.",
		"curl -sS -i -X DELETE",
	} {
		if !strings.Contains(writePack.ReplayScript, want) {
			t.Errorf("write replay script missing %q:\n%s", want, writePack.ReplayScript)
		}
	}
	if writePack.Contract.Safety.WritesExcluded {
		t.Error("write pack must not claim writes were excluded")
	}

	readIn, _ := confirmedInput(t)
	readPack, err := Build(readIn)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(readPack.Markdown, "## State verification") {
		t.Errorf("read markdown must not carry a write section:\n%s", readPack.Markdown)
	}
	for _, banned := range []string{"WARNING", "state-changing"} {
		if strings.Contains(readPack.ReplayScript, banned) {
			t.Errorf("read replay script must not contain %q:\n%s", banned, readPack.ReplayScript)
		}
	}
	if !readPack.Contract.Safety.WritesExcluded {
		t.Error("read pack must record writes as excluded")
	}
}

// An unverified cleanup is called out loudly in the
// report, never silently dropped.
func TestBuildCleanupUnverifiedWarning(t *testing.T) {
	in, _ := confirmedInput(t)
	in.Decision.Class = oracle.ClassObjectWrite
	in.WritesUsed = true
	in.First.Exchange.Method = "PUT"
	in.Second.Exchange.Method = "PUT"
	in.Write = &WriteEvidence{
		Method:          "PUT",
		PreStateHash:    strings.Repeat("c", 64),
		PostStateHash:   strings.Repeat("d", 64),
		PreStatus:       200,
		PostStatus:      200,
		CleanupVerified: false,
		CleanupDetail:   "owner read after restore did not match pre-state",
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown,
		"**WARNING: cleanup was not verified; the canary object may be left altered in the target environment.**") {
		t.Fatalf("unverified cleanup warning missing:\n%s", pack.Markdown)
	}
	if !strings.Contains(pack.ReplayScript, "# WARNING: this replays a state-changing write") {
		t.Fatalf("write replay warning missing:\n%s", pack.ReplayScript)
	}
}

// The default remediation must steer the fix to the data
// layer, 404 (not 403) for non-owned objects, and a
// two-user regression test — in both the contract and
// the Markdown report, for read and write packs alike.
func TestBuildRemediationContent(t *testing.T) {
	writePack, _ := buildWritePack(t)
	readIn, _ := confirmedInput(t)
	readPack, err := Build(readIn)
	if err != nil {
		t.Fatal(err)
	}
	for name, pack := range map[string]Pack{"read": readPack, "write": writePack} {
		for _, artefact := range []string{pack.Contract.Remediation, pack.Markdown} {
			lower := strings.ToLower(artefact)
			for _, want := range []string{"data layer", "404", "two-user"} {
				if !strings.Contains(lower, want) {
					t.Errorf("%s pack remediation missing %q:\n%s", name, want, artefact)
				}
			}
		}
		if !strings.Contains(pack.Contract.Remediation, "return 404 (not 403)") {
			t.Errorf("%s pack remediation must prefer 404 over 403: %q",
				name, pack.Contract.Remediation)
		}
		if !strings.Contains(pack.Markdown, "## Fix\n\n"+pack.Contract.Remediation) {
			t.Errorf("%s markdown Fix section does not carry the remediation", name)
		}
	}
}

// Neither the raw canary marker nor any identity's auth
// token may appear in any artefact of a write pack; the
// marker is bound by hash only.
func TestBuildWritePackRedactsMarkerAndToken(t *testing.T) {
	pack, marker := buildWritePack(t)
	for name, artefact := range map[string]string{
		"json": string(pack.ContractJSON), "md": pack.Markdown, "script": pack.ReplayScript,
	} {
		for _, secret := range []string{marker, "bob-token", "alice-token", "Bearer "} {
			if strings.Contains(artefact, secret) {
				t.Errorf("secret %q leaked into write pack %s", secret, name)
			}
		}
	}
	if pack.Contract.Canary.MarkerSHA256 == "" ||
		strings.Contains(pack.Contract.Canary.MarkerSHA256, marker) {
		t.Fatalf("canary binding is not hash-only: %q", pack.Contract.Canary.MarkerSHA256)
	}
	if !strings.Contains(pack.Markdown, "Canary marker SHA-256: `"+pack.Contract.Canary.MarkerSHA256+"`") {
		t.Fatalf("markdown missing marker hash binding:\n%s", pack.Markdown)
	}
	// The script takes the credential from the environment,
	// never from a baked-in value.
	if !strings.Contains(pack.ReplayScript, "Authorization: $B0LA_ACCESSED_AS_AUTH") {
		t.Fatalf("replay script must read auth from the environment:\n%s", pack.ReplayScript)
	}
}

// TestFunctionEvidencePack pins the BFLA pack shape:
// API5/CWE-863 mapping, admin/low/unauth matrix,
// redacted traces, low-privilege curl placeholder, and
// a private-value proof binding without a canary hash.
func TestFunctionEvidencePack(t *testing.T) {
	private := "admin-only-" + "private-value"
	d := oracle.Decision{
		Verdict: oracle.Confirmed, Rule: "function_privileged_proof",
		Class: oracle.ClassFunctionLevel, OwnerLabel: "admin", AccessedAs: "bob",
		Reportable: true, Reproductions: 2,
		Reason: "bob received the privileged proof value",
	}
	ex := func(label string) models.Exchange {
		return models.Exchange{
			IdentityLabel: label, Method: "GET",
			URL:    "http://127.0.0.1:8888/admin/users?note=" + private,
			Status: 200, ResponseBody: `{"note":"` + private + `"}`,
		}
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
					URL: "http://127.0.0.1:8888/admin/users", Status: 200,
					ProofPresent: "yes", Trace: "GET /admin/users -> 200\n< body: " + private},
				{Name: "Low-privilege (run 1)", Identity: "bob", Method: "GET",
					URL: "http://127.0.0.1:8888/admin/users", Status: 200, ProofPresent: "yes"},
				{Name: "Unauthenticated", Identity: "unauthenticated", Method: "GET",
					URL: "http://127.0.0.1:8888/admin/users", Status: 401, ProofPresent: "no"},
			},
			RedactValues: []string{private},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if pack.Contract.Finding.OWASP != "API5:2023" || pack.Contract.Finding.CWE != "CWE-863" {
		t.Fatalf("mapping = %s %s", pack.Contract.Finding.OWASP, pack.Contract.Finding.CWE)
	}
	if !strings.HasPrefix(pack.Contract.Finding.Title, "BFLA:") {
		t.Fatalf("title = %q", pack.Contract.Finding.Title)
	}
	for _, artefact := range []string{pack.Markdown, pack.HTML, pack.ReplayScript, string(pack.ContractJSON)} {
		if strings.Contains(artefact, private) {
			t.Fatal("raw private value leaked into evidence artefact")
		}
	}
	for _, want := range []string{"Comparison matrix", "Admin baseline",
		"Unauthenticated", "Redacted traces", "function-level authorization"} {
		if !strings.Contains(pack.Markdown, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
	if !strings.Contains(pack.ReplayScript, "$B0LA_LOW_PRIV_AUTH") {
		t.Errorf("replay script missing placeholder:\n%s", pack.ReplayScript)
	}
	sarifRaw, err := pack.SARIF()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sarifRaw), private) ||
		!strings.Contains(string(sarifRaw), "Broken function level authorization") {
		t.Fatal("sarif leak or wrong class description")
	}
}
