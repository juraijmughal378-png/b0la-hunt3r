package evidence

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Review 2026-12-28 (wave A, lane 3): credential shapes
// that rode verbatim into every artefact, and sealing
// asymmetries for empty artefacts.

const review28Secret = "hunter2-secret-value"

// Known credential token shapes (the packverify echo
// sanitiser already knows these) in free text: a trace
// or reason quoting a leaked GitHub/AWS/JWT/Slack token
// shipped it in the pack JSON, both reports and SARIF.
func TestReview20261228KnownTokenShapesScrubbed(t *testing.T) {
	for name, shape := range map[string]string{
		"github":      "saw ghp_" + strings.Repeat("A1", 18),
		"github-pat":  "saw github_pat_" + strings.Repeat("A1_", 10),
		"aws":         "saw AKIA" + "1234567890ABCDEF",
		"jwt":         "saw eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
		"stripe":      "saw sk-live-" + strings.Repeat("a1", 12),
		"slack":       "saw xoxb-" + strings.Repeat("1234-", 4) + "abcd",
		"gitlab":      "saw glpat-" + strings.Repeat("a1_-", 6),
		"slack-hook":  "saw https://hooks.slack.com/services/T0123ABC/B0456DEF/" + review28Secret,
		"discord":     "saw https://discord.com/api/webhooks/123456789/" + review28Secret,
		"pem":         "saw -----BEGIN PRIVATE KEY----- " + strings.Repeat("QUJD", 12),
		"openai-proj": "saw sk-proj-" + strings.Repeat("a1", 12),
	} {
		in, _ := confirmedInput(t)
		in.Decision.Reason = shape
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		// The distinguishing tail must not survive.
		tail := shape[strings.LastIndex(shape, " ")+1:]
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, tail) {
				t.Errorf("%s: known token leaked into %s", name, art)
			}
		}
	}
	// Positive control: a bare SHA-256 hash in prose is
	// evidence, not a credential, and stays readable.
	hash := strings.Repeat("0123456789abcdef", 4)
	in, _ := confirmedInput(t)
	in.Decision.Reason = "capture sha256 " + hash + " matched on both runs"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, hash) {
		t.Error("bare capture hash was scrubbed from the report")
	}
}

// Credential assignments in disguise — percent-encoded,
// JSON-escaped, HTML-entity, fullwidth and lookalike
// spellings of the name or separator — are still
// credential assignments. The plain-spelling regexes
// never fired on them, so the value shipped verbatim.
func TestReview20261228EncodedCredentialAssignmentsScrubbed(t *testing.T) {
	for name, shape := range map[string]string{
		"pct-separator":    "login password%3D" + review28Secret,
		"pct-colon":        "login password%3A" + review28Secret,
		"pct-name-letter":  "login pass%77ord=" + review28Secret,
		"json-escape-sep":  `login password\u003d` + review28Secret,
		"json-escape-name": `{"pass\u0077ord":"` + review28Secret + `"}`,
		"entity-separator": "login password&#61;" + review28Secret,
		"entity-hex-sep":   "login token&#x3d;" + review28Secret,
		"fullwidth-eq":     "login password＝" + review28Secret,
		"fullwidth-name":   "login ｐａｓｓｗｏｒｄ=" + review28Secret,
		"lookalike-name":   "login pаssword=" + review28Secret, // Cyrillic а
		"zw-split-name":    "login pass\u200bword=" + review28Secret,
		"bearer-pct":       "header Bearer%20" + review28Secret,
	} {
		in, _ := confirmedInput(t)
		in.Decision.Reason = shape
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, review28Secret) {
				t.Errorf("%s: disguised credential leaked into %s", name, art)
			}
		}
	}
	// Positive control: ordinary prose stays readable.
	in, _ := confirmedInput(t)
	in.Decision.Reason = "the password policy and token bucket were discussed; 100% coverage"
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, "password policy") ||
		!strings.Contains(pack.Markdown, "100% coverage") {
		t.Error("ordinary credential prose was scrubbed from the report")
	}
}

// Credential shapes in a control-leg URL (outside the
// proof contract): OAuth code / refresh parameters, a
// credential assignment nested in a benign parameter
// value, and an assignment carried in the parameter
// name itself all rode into the reports and replay.sh.
func TestReview20261228URLCredentialShapesScrubbed(t *testing.T) {
	for name, suffix := range map[string]string{
		"oauth-code":     "?code=" + review28Secret,
		"refresh":        "?refresh=" + review28Secret,
		"nested-value":   "?next=password%3D" + review28Secret,
		"name-carried":   "?password%3D" + review28Secret,
		"matrix-code":    ";code=" + review28Secret,
		"assertion":      "?assertion=" + review28Secret,
		"client-assert":  "?client_assertion=" + review28Secret,
		"verification":   "?verification_code=" + review28Secret,
		"known-in-value": "?next=ghp_" + strings.Repeat("A1", 18),
	} {
		in, _ := confirmedInput(t)
		unauth := replay.Result{Exchange: models.Exchange{
			IdentityLabel: "unauthenticated", Method: "GET",
			URL: in.First.Exchange.URL + suffix, Status: 401,
		}}
		unauth.Trace.Method = "GET"
		unauth.Trace.URL = unauth.Exchange.URL
		in.Unauthenticated = &unauth
		pack, err := Build(in)
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		for art, s := range reviewArtefacts(t, pack) {
			if strings.Contains(s, review28Secret) ||
				strings.Contains(s, "ghp_"+strings.Repeat("A1", 18)) {
				t.Errorf("%s: URL credential leaked into %s", name, art)
			}
		}
	}
	// Positive control: benign parameters stay readable.
	in, _ := confirmedInput(t)
	unauth := replay.Result{Exchange: models.Exchange{
		IdentityLabel: "unauthenticated", Method: "GET",
		URL: in.First.Exchange.URL + "?view=full&page=2", Status: 401,
	}}
	unauth.Trace.Method = "GET"
	unauth.Trace.URL = unauth.Exchange.URL
	in.Unauthenticated = &unauth
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pack.Markdown, "view=full") {
		t.Error("benign query parameter was scrubbed from the report")
	}
}

// Sealing asymmetry: WritePack refuses an empty
// report/replay and VerifyDir rejects one, but
// SealManifest/WriteManifest sealed empty artefacts
// (and WritePack sealed a whitespace-only HTML report)
// into a pack its own verifier then rejects.
func TestReview20261228SealRefusesEmptyArtefacts(t *testing.T) {
	in, _ := confirmedInput(t)
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	write := func(t *testing.T, files map[string][]byte) string {
		t.Helper()
		dir := t.TempDir()
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	genuine := map[string][]byte{
		packverify.PackFile:   pack.ContractJSON,
		packverify.ReportFile: []byte(pack.Markdown),
		packverify.ReplayFile: []byte(pack.ReplayScript),
		"report.html":         []byte(pack.HTML),
	}
	for _, empty := range []string{
		packverify.ReportFile, packverify.ReplayFile,
		"report.html", "report.sarif",
	} {
		files := map[string][]byte{}
		for k, v := range genuine {
			files[k] = v
		}
		files[empty] = []byte("  \n\t\n")
		dir := write(t, files)
		if _, err := SealManifest(dir, false); err == nil {
			t.Errorf("SealManifest sealed pack with empty %s", empty)
		}
		if _, err := os.Stat(filepath.Join(dir, packverify.ManifestFile)); !os.IsNotExist(err) {
			t.Errorf("empty %s: refused seal left a manifest behind", empty)
		}
	}
	// WritePack: whitespace-only HTML is not a report.
	blank := pack
	blank.HTML = "  \n"
	if err := WritePack(filepath.Join(t.TempDir(), "blank-html"), blank); err == nil {
		t.Error("WritePack sealed a whitespace-only HTML report")
	}
	// Positive control: the genuine pack seals and verifies.
	dir := write(t, genuine)
	if _, err := SealManifest(dir, false); err != nil {
		t.Fatalf("genuine pack seal refused: %v", err)
	}
	if res := packverify.VerifyDir(dir); !res.Valid {
		t.Fatalf("genuine sealed pack refused: %+v", res)
	}
}
