package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 6B (2026-12-22) cmd-surface review: secret echo
// and path traversal.
//
// 1. A secret-bearing filename / flag value / target URL
// must not be echoed to stdout/stderr. Errors get logged
// and pasted into reports; earlier reviews (1 and 3)
// fixed this for report-lint / soft200-judge /
// profile-diff, but the shared loaders and the report /
// ML / bench commands still printed the raw path (via
// %v on the os error, or an explicit %s), and the legacy
// front end echoed unknown arguments and the in-scope
// target URL whole (query token included).
//
// 2. An --out path that is a planted symlink must not be
// followed: writing a report through it truncates the
// link target, which can live outside the directory the
// operator pointed at. The write must replace the link
// itself (atomic rename) and leave the target untouched.
// writeIdentitiesFile is the sharpest case: it writes
// live session tokens.

func wave6bMarker() string {
	// Assembled at runtime; no credential-shaped literal.
	return "wave6b" + strings.Repeat("x", 8) + "marker"
}

func TestWave6BReadErrorsDoNotEchoSecretPath(t *testing.T) {
	marker := wave6bMarker()
	dir := t.TempDir()
	missing := filepath.Join(dir, "token-"+marker+".json")
	sample := "../../../examples/sample-export.json"
	cases := map[string][]string{
		"analyze":          {"analyze", missing},
		"coverage-spec":    {"coverage", "--spec", missing, sample},
		"plan-lint":        {"plan-lint", missing},
		"matrix-report":    {"matrix-report", "--owner", "alice", "--as", "bob", "--in", missing},
		"client-report":    {"client-report", missing},
		"client-matrix":    {"client-report", "--matrix", missing},
		"ml-export":        {"ml-export", "--export", missing, "--owner", "alice", "--other", "bob"},
		"ml-rank":          {"ml-rank", "--weights", missing, "--owner", "alice", "--other", "bob", sample},
		"bench-manifest":   {"bench-manifest", missing},
		"autorize-import":  {"autorize-import", missing},
		"autorize-truth":   {"autorize-import", "--truth", missing, "../../../examples/autorize-verdicts-sample.csv"},
		"evidence-index":   {"evidence-index", missing},
		"validate-config":  {"validate-config", missing},
		"jwt-claims":       {"jwt-claims", missing},
		"proof-contract":   {"proof-contract", missing},
		"calibrate":        {"calibrate", missing, missing},
		"import-har":       {"import-har", missing, "--as", "alice", "--out", filepath.Join(dir, "o.json")},
		"signals-calib":    {"signals", "--html", filepath.Join(dir, "r.html"), "--calibration", "lab=" + missing + ":" + missing, sample},
		"draft-plan":       {"draft-plan", "--owner", "alice", missing},
		"mutate-plan":      {"mutate-plan", "--owner-id", "42", "--other-id", "99", missing},
		"replay-identity":  {"replay", "--identities", missing, "--owner", "alice", "--as", "bob", sample},
		"matrix-plan":      {"authz-matrix", "--identities", missing, "--owner", "alice", "--as", "bob", "--allow-writes", "--plan", missing},
		"record-seeds":     {"record", "--flows", missing, "--creds", missing, "--out-dir", dir, "--seeds-file", missing},
		"login-flows":      {"login", "--flows", missing, "--creds", missing, "--out", filepath.Join(dir, "ids.yaml")},
		"bench-manifest-v": {"bench-manifest", "../../../examples/bench-manifest-sample.json", "arm=" + missing},
		"verify-action-id": {"verify-action", "--identities", missing, "--admin", "alice", "--as", "bob", "--url", "http://127.0.0.1:8888/admin"},
		"verify-write-id":  {"verify-write", "--identities", missing, "--owner", "alice", "--as", "bob", "--allow-writes", "--marker-file", missing, "--read-url", "http://127.0.0.1:8888/notes/1", "--write-method", "PUT", "--write-url", "http://127.0.0.1:8888/notes/1"},
	}
	for name, argv := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := runCLI(argv...)
			if code == 0 {
				t.Fatalf("exit=0, want failure for missing input (out=%q)", out)
			}
			if strings.Contains(out+errOut, marker) {
				t.Fatalf("secret path echoed: out=%q err=%q", out, errOut)
			}
		})
	}
}

func TestWave6BFlagAndTargetEcho(t *testing.T) {
	marker := wave6bMarker()
	cases := map[string][]string{
		"legacy-unknown-flag": {"--api-key=" + marker},
		"lab-recipes":         {"lab-recipes", "--lab", marker},
		"target-in-scope":     {"http://127.0.0.1:8888/api/things/1?token=" + marker},
		"target-out-of-scope": {"https://example.com/api?token=" + marker},
		"target-userinfo":     {"http://user:" + marker + "@127.0.0.1:8888/"},
		"gql-paths-flag":      {"gql-paths", "--api-key=" + marker, "../../../examples/sample-export.json"},
		"gql-live-mode":       {"gql-live", "--mode", marker},
		"verify-action-hdr":   {"verify-action", "--identities", "x.yaml", "--admin", "alice", "--as", "bob", "--url", "http://127.0.0.1:8888/admin", "--header", marker},
	}
	for name, argv := range cases {
		t.Run(name, func(t *testing.T) {
			_, out, errOut := runCLI(argv...)
			if strings.Contains(out+errOut, marker) {
				t.Fatalf("secret echoed: out=%q err=%q", out, errOut)
			}
		})
	}
}

func TestWave6BSuccessLinesDoNotEchoSecretPath(t *testing.T) {
	marker := wave6bMarker()
	dir := t.TempDir()

	// plan-lint success names the file.
	plan := filepath.Join(dir, "token-"+marker+".json")
	if err := os.WriteFile(plan, []byte(`{"checks":[{"name":"put","read_url":"http://127.0.0.1:8888/notes/1","write_method":"PUT","write_url":"http://127.0.0.1:8888/notes/1","write_body":"{}","restore_url":"http://127.0.0.1:8888/notes/1","restore_body":"{\"body\":\"{{marker}}\"}"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := runCLI("plan-lint", plan); code != 0 ||
		strings.Contains(out+errOut, marker) {
		t.Fatalf("plan-lint code=%d out=%q err=%q", code, out, errOut)
	}

	// matrix-report --out success line names the out path.
	matrixJSON := filepath.Join(dir, "matrix.json")
	if err := os.WriteFile(matrixJSON, []byte(
		`[{"name":"put-other","method":"PUT","verdict":"CONFIRMED","class":"object_write","reportable":true,"cleanup_verified":true,"detail":"d","duration_ms":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "token-"+marker+".md")
	if code, stdout, errOut := runCLI("matrix-report", "--owner", "alice",
		"--as", "bob", "--in", matrixJSON, "--out", out); code != 0 ||
		strings.Contains(stdout+errOut, marker) {
		t.Fatalf("matrix-report code=%d out=%q err=%q", code, stdout, errOut)
	}

	// ml-export --out success line names the out path.
	csvOut := filepath.Join(dir, "token-"+marker+".csv")
	if code, stdout, errOut := runCLI("ml-export", "--rows", "10",
		"--out", csvOut); code != 0 ||
		strings.Contains(stdout+errOut, marker) {
		t.Fatalf("ml-export code=%d out=%q err=%q", code, stdout, errOut)
	}

	// validate-config success names the config path (the
	// file holds live tokens; its name must not be logged).
	ids := filepath.Join(dir, "token-"+marker+".yaml")
	if err := os.WriteFile(ids, []byte(
		"identities:\n  - label: \"alice\"\n    auth_headers:\n      Authorization: \"Bearer x\"\n  - label: \"bob\"\n    auth_headers:\n      Authorization: \"Bearer y\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, errOut := runCLI("validate-config", ids); code != 0 ||
		strings.Contains(stdout+errOut, marker) {
		t.Fatalf("validate-config code=%d out=%q err=%q", code, stdout, errOut)
	}
}

// plantSymlink creates victim (outside the output dir)
// and a symlink at link pointing at it.
func plantSymlink(t *testing.T) (dir, victim, link string) {
	t.Helper()
	dir = t.TempDir()
	victim = filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(victim, []byte("victim-original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(dir, "out")
	if err := os.Mkdir(outDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link = filepath.Join(outDir, "report.out")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	return dir, victim, link
}

func assertVictimUntouched(t *testing.T, victim, link string) {
	t.Helper()
	raw, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != "victim-original\n" {
		t.Fatalf("write followed symlink and clobbered target: %q", raw)
	}
	info, err := os.Lstat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatal("output path is still a symlink after write")
	}
}

func TestWave6BOutSymlinkNotFollowed(t *testing.T) {
	// matrix-report --out
	_, victim, link := plantSymlink(t)
	dir := filepath.Dir(victim)
	matrixJSON := filepath.Join(dir, "matrix.json")
	if err := os.WriteFile(matrixJSON, []byte(
		`[{"name":"put-other","method":"PUT","verdict":"CONFIRMED","class":"object_write","reportable":true,"cleanup_verified":true,"detail":"d","duration_ms":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runCLI("matrix-report", "--owner", "alice",
		"--as", "bob", "--in", matrixJSON, "--out", link); code != 0 {
		t.Fatalf("matrix-report exit=%d err=%q", code, errOut)
	}
	assertVictimUntouched(t, victim, link)

	// ml-export --out (os.Create followed the link)
	_, victim, link = plantSymlink(t)
	if code, _, errOut := runCLI("ml-export", "--rows", "10",
		"--out", link); code != 0 {
		t.Fatalf("ml-export exit=%d err=%q", code, errOut)
	}
	assertVictimUntouched(t, victim, link)

	// draft-plan --out
	_, victim, link = plantSymlink(t)
	if code, _, errOut := runCLI("draft-plan", "--owner", "alice",
		"--out", link, "../../../examples/sample-export.json"); code != 0 {
		t.Fatalf("draft-plan exit=%d err=%q", code, errOut)
	}
	assertVictimUntouched(t, victim, link)

	// evidence-index --out (empty packs dir is fine)
	_, victim, link = plantSymlink(t)
	packs := t.TempDir()
	if code, _, errOut := runCLI("evidence-index", "--out", link, packs); code != 0 {
		t.Fatalf("evidence-index exit=%d err=%q", code, errOut)
	}
	assertVictimUntouched(t, victim, link)

	// signals --md
	_, victim, link = plantSymlink(t)
	if code, _, errOut := runCLI("signals", "--md", link,
		"../../../examples/sample-export.json"); code != 0 {
		t.Fatalf("signals exit=%d err=%q", code, errOut)
	}
	assertVictimUntouched(t, victim, link)
}

func TestWave6BWriteIdentitiesSymlinkNotFollowed(t *testing.T) {
	_, victim, link := plantSymlink(t)
	ids := []models.Identity{{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + wave6bMarker()},
	}}
	if err := writeIdentitiesFile(ids, link); err != nil {
		t.Fatal(err)
	}
	assertVictimUntouched(t, victim, link)
	info, err := os.Stat(link)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("identities file mode=%o want 600", info.Mode().Perm())
	}
	raw, err := os.ReadFile(link)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "alice") {
		t.Fatalf("identities file not written at link path: %q", raw)
	}
}

// The record label comes from the flows file, whose
// validation allows slashes and dots: a traversal label
// must never produce an export path outside --out-dir.
func TestWave6BRecordExportPathTraversal(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "exports")
	for _, label := range []string{
		"../../evil", "../evil", "a/b", `a\b`, "..", ".",
		"", "/abs/evil", "a/../../evil", "evil\x00x",
	} {
		if path, ok := recordExportPath(outDir, label); ok {
			t.Errorf("label %q accepted -> %q", label, path)
		}
	}
	for _, label := range []string{"alice", "bob-2", "user_1", "a.b"} {
		path, ok := recordExportPath(outDir, label)
		if !ok || filepath.Dir(path) != outDir ||
			filepath.Base(path) != label+".json" {
			t.Errorf("label %q -> %q ok=%v", label, path, ok)
		}
	}
	// A planted symlink at the export path is refused
	// before the in-place recorder writer sees it.
	_, _, link := plantSymlink(t)
	if err := refuseSymlinkTarget(link); err == nil {
		t.Fatal("refuseSymlinkTarget accepted a symlink")
	}
	if err := refuseSymlinkTarget(
		filepath.Join(t.TempDir(), "new.json")); err != nil {
		t.Fatalf("refuseSymlinkTarget refused a new path: %v", err)
	}
}

func TestWave6BErrNoEchoScrubsPathAndBase(t *testing.T) {
	marker := wave6bMarker()
	path := "/tmp/x/token-" + marker + ".json"
	err := &os.PathError{Op: "open", Path: path, Err: os.ErrNotExist}
	if got := errNoEcho(err, path); strings.Contains(got, marker) ||
		!strings.Contains(got, "file does not exist") {
		t.Fatalf("errNoEcho = %q", got)
	}
	// Short base names must not mangle the message.
	if got := errNoEcho(
		&os.PathError{Op: "open", Path: "/tmp/a", Err: os.ErrNotExist},
		"/tmp/a"); !strings.Contains(got, "open") {
		t.Fatalf("errNoEcho mangled short-base error: %q", got)
	}
	if got := flagNameOnly("--api-key=" + marker); got != "--api-key" {
		t.Fatalf("flagNameOnly = %q", got)
	}
}
