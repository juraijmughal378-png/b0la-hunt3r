package evidence

// POSIX / safety review lane AH (2026-12-24): replay.sh
// beyond lane E. The script declares #!/bin/sh, so it is
// syntax-checked under sh, dash and bash, and executed
// under sh/dash against a stub curl that records its
// exact argv. Hostile recorded values (URL, body, method)
// and hostile environment values (the Authorization
// header) must arrive as single inert arguments, never
// as shell syntax. Reproduced holes pinned here:
//   - http_proxy/https_proxy/all_proxy in the reviewer's
//     environment steered legs (Authorization included)
//     through a proxy despite curl -q;
//   - a HEAD leg used -X HEAD, so curl waited for a body
//     that never comes (exit 18 / hang on keep-alive);
//   - no per-leg timeout, so one slow leg hung the
//     whole matrix forever;
//   - every leg could fail at transport level and the
//     script still exited 0;
//   - a NUL byte in the recorded body/method was
//     silently dropped by dash, replaying an altered
//     request instead of refusing the leg;
//   - CR/LF in an auth env var injected extra headers
//     (curl sends them verbatim).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// posixInput builds a generator-level Input (no Build
// contract gate) with four same-origin read legs.
func posixInput() Input {
	ex := func(path string, status int) models.Exchange {
		return models.Exchange{Method: "GET", Status: status,
			URL: "http://127.0.0.1:9" + path}
	}
	unauth := replay.Result{Exchange: ex("/api/control", 401)}
	unauth.Exchange.IdentityLabel = "unauthenticated"
	return Input{
		Decision:        oracle.Decision{Class: oracle.ClassObjectRead},
		Baseline:        ex("/api/owner", 200),
		First:           replay.Result{Exchange: ex("/api/run1", 200)},
		Second:          replay.Result{Exchange: ex("/api/run2", 200)},
		Unauthenticated: &unauth,
	}
}

type stubCall struct {
	Args   []string `json:"args"`
	Hashes []string `json:"hashes"`
}

// stubCurlDir installs a python3 curl stub that appends
// one JSON line per invocation (exact argv + per-arg
// SHA-256 of the raw bytes) to $B0LA_STUB_LOG and exits
// 7 when any argument contains $B0LA_STUB_FAIL.
func stubCurlDir(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3 for curl stub")
	}
	dir := t.TempDir()
	stub := "#!/usr/bin/env python3\n" +
		"import hashlib, json, os, sys\n" +
		"args = sys.argv[1:]\n" +
		"rec = {\"args\": args, \"hashes\": [hashlib.sha256(os.fsencode(a)).hexdigest() for a in args]}\n" +
		"with open(os.environ[\"B0LA_STUB_LOG\"], \"a\") as fh:\n" +
		"    fh.write(json.dumps(rec) + \"\\n\")\n" +
		"fail = os.environ.get(\"B0LA_STUB_FAIL\", \"\")\n" +
		"sys.stdout.write(\"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\n{}\")\n" +
		"sys.exit(7 if fail and any(fail in a for a in args) else 0)\n"
	if err := os.WriteFile(filepath.Join(dir, "curl"), []byte(stub), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// runReplay executes script under shell with a clean
// environment (stub curl first on PATH) and returns
// combined output, exit code and the recorded calls.
func runReplay(t *testing.T, shell, script, stubDir string,
	env map[string]string) (string, int, []stubCall) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(dir, "calls.jsonl")
	cmd := exec.Command(shell, path)
	cmd.Env = []string{
		"PATH=" + stubDir + ":/usr/bin:/bin",
		"HOME=" + dir,
		"B0LA_STUB_LOG=" + logPath,
	}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("run %s: %v\n%s", shell, err, out)
		}
		code = ee.ExitCode()
	}
	var calls []stubCall
	if raw, rerr := os.ReadFile(logPath); rerr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
			if line == "" {
				continue
			}
			var c stubCall
			if jerr := json.Unmarshal([]byte(line), &c); jerr != nil {
				t.Fatalf("stub log line %q: %v", line, jerr)
			}
			calls = append(calls, c)
		}
	}
	return string(out), code, calls
}

func shellsAvailable(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, name := range []string{"sh", "dash", "bash"} {
		if p, err := exec.LookPath(name); err == nil {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Skip("no POSIX shell available")
	}
	return out
}

func argIndex(args []string, want string) int {
	for i, a := range args {
		if a == want {
			return i
		}
	}
	return -1
}

func hashOfString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// Syntax under every shell present, and no bashisms in
// the generated text: the shebang promises /bin/sh.
func TestReplayPOSIXSyntaxAndNoBashisms(t *testing.T) {
	in := posixInput()
	in.First.Exchange.Method = "POST"
	in.First.Exchange.RequestBody = "'; rm -rf /; echo '$(id)' \"`id`\"\nsecond line\r\n\ttabbed"
	in.Second.Exchange.Method = "POST"
	in.Second.Exchange.RequestBody = in.First.Exchange.RequestBody
	script := replayScript(in)
	// Scan code lines only: comments may legitimately
	// mention the constructs being banned.
	var code strings.Builder
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		code.WriteString(line + "\n")
	}
	for _, banned := range []string{
		"[[", "\nlocal ", "\tlocal ", "function ", "source ", "&>",
		"echo -", "$RANDOM", "declare", "typeset",
		"set -o pipefail", "${!",
	} {
		if strings.Contains(code.String(), banned) {
			t.Errorf("bashism %q in replay script:\n%s", banned, script)
		}
	}
	if !strings.HasPrefix(script, "#!/bin/sh\n") ||
		!strings.Contains(script, "\nset -eu\n") {
		t.Errorf("script must start with sh shebang and set -eu:\n%s", script)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.sh")
	if err := os.WriteFile(path, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, shell := range shellsAvailable(t) {
		out, err := exec.Command(shell, "-n", path).CombinedOutput()
		if err != nil {
			t.Errorf("%s -n failed: %v\n%s\nscript:\n%s", shell, err, out, script)
		}
	}
}

// Hostile recorded body/method and hostile auth env value
// reach curl as exact single arguments under sh and
// dash; nothing executes. Every leg carries the proxy
// kill-switch and the per-leg timeout, -q first, URL
// last behind --.
func TestReplayHostileValuesAreSingleArgs(t *testing.T) {
	stub := stubCurlDir(t)
	sentinelDir := t.TempDir()
	s1 := filepath.Join(sentinelDir, "pwned1")
	s2 := filepath.Join(sentinelDir, "pwned2")
	body := "'; touch " + s1 + "; echo '$(touch " + s2 + ")' \"`touch " + s1 + "`\"\n" +
		"line2\r\n\ttabbed \\backslash $HOME ${IFS} * ? ~ # !\n" +
		"\xff\xfe invalid-utf8 'quotes' \"dquotes\""
	method := "get';touch " + s1 + ";echo '"
	auth := "Bearer x'; touch " + s1 + "; echo '$(touch " + s2 + ")'"
	in := posixInput()
	in.First.Exchange.Method = method
	in.First.Exchange.RequestBody = body
	script := replayScript(in)
	for _, shell := range shellsAvailable(t) {
		if strings.HasSuffix(shell, "bash") {
			continue // execution contract is sh/dash; bash only syntax-checked
		}
		out, code, calls := runReplay(t, shell, script, stub, map[string]string{
			"B0LA_ACCESSED_AS_AUTH": auth,
			"B0LA_OWNER_AUTH":       "Bearer owner",
			"http_proxy":            "http://127.0.0.1:9",
			"https_proxy":           "http://127.0.0.1:9",
			"all_proxy":             "http://127.0.0.1:9",
		})
		if code != 0 {
			t.Fatalf("%s exit=%d:\n%s\nscript:\n%s", shell, code, out, script)
		}
		// The hostile method is not a safe verb, so the
		// finding replays as state-changing: baseline,
		// accessed run 1 and control run; the
		// reproduction leg is a comment.
		if len(calls) != 3 {
			t.Fatalf("%s: want 3 curl calls, got %d:\n%s", shell, len(calls), out)
		}
		for i, c := range calls {
			if len(c.Args) == 0 || c.Args[0] != "-q" {
				t.Errorf("%s call %d: -q not first arg: %q", shell, i, c.Args)
			}
			if j := argIndex(c.Args, "--noproxy"); j < 0 ||
				j+1 >= len(c.Args) || c.Args[j+1] != "*" {
				t.Errorf("%s call %d: proxy env not disabled: %q", shell, i, c.Args)
			}
			if j := argIndex(c.Args, "--max-time"); j < 0 ||
				j+1 >= len(c.Args) || c.Args[j+1] != "30" {
				t.Errorf("%s call %d: no per-leg timeout: %q", shell, i, c.Args)
			}
			if j := argIndex(c.Args, "--"); j < 0 || j != len(c.Args)-2 {
				t.Errorf("%s call %d: URL not last behind --: %q", shell, i, c.Args)
			}
		}
		// Leg 2 is the hostile one: exact method, body
		// bytes and header value as single arguments.
		leg2 := calls[1]
		if argIndex(leg2.Args, strings.ToUpper(method)) < 0 {
			t.Errorf("%s: hostile method not one exact arg: %q", shell, leg2.Args)
		}
		bodyHash := hashOfString(body)
		foundBody := false
		for _, h := range leg2.Hashes {
			if h == bodyHash {
				foundBody = true
			}
		}
		if !foundBody {
			t.Errorf("%s: hostile body bytes altered: %q", shell, leg2.Args)
		}
		if argIndex(leg2.Args, "Authorization: "+auth) < 0 {
			t.Errorf("%s: hostile auth not one exact header arg: %q", shell, leg2.Args)
		}
		// Control leg sends an explicitly empty header.
		if argIndex(calls[2].Args, "Authorization:") < 0 {
			t.Errorf("%s: control leg header not empty: %q", shell, calls[2].Args)
		}
	}
	for _, s := range []string{s1, s2} {
		if _, err := os.Stat(s); err == nil {
			t.Errorf("hostile value executed: %s created", s)
		}
	}
}

// Environment contract: required var missing/empty fails
// before any leg; CR/LF in either auth var is refused
// before any leg (header injection); optional var
// unset/empty skips only the baseline leg.
func TestReplayEnvHandling(t *testing.T) {
	stub := stubCurlDir(t)
	script := replayScript(posixInput())
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	cases := []struct {
		name      string
		env       map[string]string
		wantCode  int // -1 = any non-zero
		wantCalls int
		wantOut   string
	}{
		{"required unset", map[string]string{}, -1, 0, "B0LA_ACCESSED_AS_AUTH"},
		{"required empty", map[string]string{"B0LA_ACCESSED_AS_AUTH": ""}, -1, 0, "B0LA_ACCESSED_AS_AUTH"},
		{"required LF injection", map[string]string{
			"B0LA_ACCESSED_AS_AUTH": "Bearer x\nX-Injected: 1"}, 2, 0, "CR/LF"},
		{"required CR injection", map[string]string{
			"B0LA_ACCESSED_AS_AUTH": "Bearer x\rX-Injected: 1"}, 2, 0, "CR/LF"},
		{"optional LF injection", map[string]string{
			"B0LA_ACCESSED_AS_AUTH": "Bearer x",
			"B0LA_OWNER_AUTH":       "Bearer y\r\nX-Injected: 1"}, 2, 0, "CR/LF"},
		{"optional unset skips baseline", map[string]string{
			"B0LA_ACCESSED_AS_AUTH": "Bearer x"}, 0, 3, "skipped: set B0LA_OWNER_AUTH"},
		{"optional empty skips baseline", map[string]string{
			"B0LA_ACCESSED_AS_AUTH": "Bearer x", "B0LA_OWNER_AUTH": ""},
			0, 3, "skipped: set B0LA_OWNER_AUTH"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, code, calls := runReplay(t, sh, script, stub, tc.env)
			if tc.wantCode == -1 {
				if code == 0 {
					t.Errorf("exit=0, want non-zero:\n%s", out)
				}
			} else if code != tc.wantCode {
				t.Errorf("exit=%d, want %d:\n%s", code, tc.wantCode, out)
			}
			if len(calls) != tc.wantCalls {
				t.Errorf("curl calls=%d, want %d:\n%s", len(calls), tc.wantCalls, out)
			}
			if !strings.Contains(out, tc.wantOut) {
				t.Errorf("output missing %q:\n%s", tc.wantOut, out)
			}
		})
	}
}

// Exit status: all legs still run after a transport
// failure, but the script exits 1 if any auto-run leg
// failed to reach the target. HTTP statuses are data
// (curl -i), never script failure.
func TestReplayExitCodesPerLeg(t *testing.T) {
	stub := stubCurlDir(t)
	script := replayScript(posixInput())
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	auth := map[string]string{
		"B0LA_ACCESSED_AS_AUTH": "Bearer x",
		"B0LA_OWNER_AUTH":       "Bearer owner",
	}
	// Middle leg (run 2) fails: control leg still runs.
	env := map[string]string{"B0LA_STUB_FAIL": "/api/run2"}
	for k, v := range auth {
		env[k] = v
	}
	out, code, calls := runReplay(t, sh, script, stub, env)
	if code != 1 {
		t.Errorf("one transport failure: exit=%d, want 1:\n%s", code, out)
	}
	if len(calls) != 4 {
		t.Errorf("legs after failure did not run: %d calls:\n%s", len(calls), out)
	}
	if !strings.Contains(out, "warning: leg failed with curl exit 7") {
		t.Errorf("failure warning missing:\n%s", out)
	}
	// Every leg fails: still all attempted, exit 1.
	env["B0LA_STUB_FAIL"] = "/api/"
	out, code, calls = runReplay(t, sh, script, stub, env)
	if code != 1 || len(calls) != 4 {
		t.Errorf("all legs fail: exit=%d calls=%d, want 1/4:\n%s", code, len(calls), out)
	}
	// All succeed: exit 0.
	out, code, calls = runReplay(t, sh, script, stub, auth)
	if code != 0 || len(calls) != 4 {
		t.Errorf("all legs ok: exit=%d calls=%d, want 0/4:\n%s", code, len(calls), out)
	}
}

// State-changing finding: exactly one accessed leg
// auto-runs (execution count, not just text), while
// read-only baseline/control legs may still run.
func TestReplayStateChangingSingleAccessedLegExecution(t *testing.T) {
	stub := stubCurlDir(t)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"delete", func(in *Input) {
			in.Decision.Class = oracle.ClassObjectDelete
			in.First.Exchange.Method = "DELETE"
			in.Second.Exchange.Method = "DELETE"
		}},
		{"post mutation classed read", func(in *Input) {
			body := `{"query":"mutation { deleteDocument(id: \"1\") { id } }"}`
			in.First.Exchange.Method = "POST"
			in.First.Exchange.RequestBody = body
			in.Second.Exchange.Method = "POST"
			in.Second.Exchange.RequestBody = body
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := posixInput()
			tc.mutate(&in)
			out, code, calls := runReplay(t, sh, replayScript(in), stub,
				map[string]string{
					"B0LA_ACCESSED_AS_AUTH": "Bearer accessed",
					"B0LA_OWNER_AUTH":       "Bearer owner",
				})
			if code != 0 {
				t.Fatalf("exit=%d:\n%s", code, out)
			}
			accessed := 0
			for _, c := range calls {
				if argIndex(c.Args, "Authorization: Bearer accessed") >= 0 {
					accessed++
				}
			}
			if accessed != 1 {
				t.Errorf("accessed leg auto-ran %d times, want exactly 1:\n%s",
					accessed, out)
			}
			if len(calls) != 3 { // baseline + accessed + control
				t.Errorf("want 3 calls (baseline/accessed/control), got %d:\n%s",
					len(calls), out)
			}
		})
	}
}

// A NUL byte cannot ride in an argv string: dash drops
// it silently, which would replay an altered request.
// Such legs are comments, and no NUL reaches the script.
func TestReplayNULValuesNotAutoRun(t *testing.T) {
	stub := stubCurlDir(t)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	in := posixInput()
	in.First.Exchange.Method = "POST"
	in.First.Exchange.RequestBody = "a\x00b"
	script := replayScript(in)
	if strings.ContainsRune(script, 0) {
		t.Errorf("NUL byte emitted into script:\n%q", script)
	}
	if !strings.Contains(script, "leg 2: cross-identity run 1") ||
		!strings.Contains(script, "not auto-replayed: recorded") ||
		!strings.Contains(script, "NUL") {
		t.Errorf("NUL leg not explained as comment:\n%s", script)
	}
	out, code, calls := runReplay(t, sh, script, stub,
		map[string]string{"B0LA_ACCESSED_AS_AUTH": "Bearer x"})
	if code != 0 {
		t.Errorf("exit=%d:\n%s", code, out)
	}
	for _, c := range calls {
		if argIndex(c.Args, "http://127.0.0.1:9/api/run1") >= 0 {
			t.Errorf("NUL-body leg auto-ran: %q", c.Args)
		}
	}

	in2 := posixInput()
	in2.Baseline.Method = "GE\x00T"
	script2 := replayScript(in2)
	if strings.ContainsRune(script2, 0) {
		t.Errorf("NUL method emitted into script:\n%q", script2)
	}
	if strings.Contains(script2, "Authorization: $B0LA_OWNER_AUTH") {
		t.Errorf("NUL-method baseline auto-runs:\n%s", script2)
	}
}

// HEAD legs must not wait for a body: --head when no
// body was recorded; -X HEAD + --data-raw preserved
// when one was (curl rejects --head with data).
func TestReplayHeadLegFlag(t *testing.T) {
	stub := stubCurlDir(t)
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	in := posixInput()
	for _, ex := range []*models.Exchange{
		&in.Baseline, &in.First.Exchange, &in.Second.Exchange,
		&in.Unauthenticated.Exchange,
	} {
		ex.Method = "HEAD"
	}
	out, code, calls := runReplay(t, sh, replayScript(in), stub,
		map[string]string{
			"B0LA_ACCESSED_AS_AUTH": "Bearer x",
			"B0LA_OWNER_AUTH":       "Bearer owner",
		})
	if code != 0 || len(calls) != 4 {
		t.Fatalf("exit=%d calls=%d:\n%s", code, len(calls), out)
	}
	for i, c := range calls {
		if argIndex(c.Args, "--head") < 0 {
			t.Errorf("call %d: HEAD leg without --head: %q", i, c.Args)
		}
		if argIndex(c.Args, "-X") >= 0 {
			t.Errorf("call %d: HEAD leg still uses -X: %q", i, c.Args)
		}
	}

	in.First.Exchange.RequestBody = "probe"
	script := replayScript(in)
	if !strings.Contains(script, "-X HEAD") ||
		!strings.Contains(script, "--data-raw 'probe'") {
		t.Errorf("HEAD-with-body leg lost method/body:\n%s", script)
	}
}
