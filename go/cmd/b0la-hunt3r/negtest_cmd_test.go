package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
)

const negtestFindingsJSON = `[
  {"id":"get-order","method":"GET","url_template":"/api/v1/orders/{id}",
   "object_id":"42","owner":"alice","attacker":"bob"},
  {"method":"DELETE","url_template":"/api/v1/orders/{id}",
   "object_id":"42","owner":"alice","attacker":"bob",
   "owner_statuses":[204]}
]`

func writeNegtestInput(t *testing.T, dir, content string) string {
	t.Helper()
	path := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runNegtest(argv ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := cmdNegtest(argv, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestCmdNegtestHappyPath(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")

	code, out, errOut := runNegtest("--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "2 case(s)") {
		t.Fatalf("stdout missing case count: %s", out)
	}
	info, err := os.Stat(outDir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("out dir perm=%o want 700", perm)
	}
	for _, name := range []string{
		negtest.GoTestFilename,
		negtest.ShellFilename,
		negtest.ManifestFilename,
	} {
		path := filepath.Join(outDir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(data) == 0 {
			t.Fatalf("%s is empty", name)
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s perm=%o want 600", name, perm)
		}
		if !strings.Contains(out, name) {
			t.Fatalf("stdout missing %s: %s", name, out)
		}
	}
}

func TestCmdNegtestWrapperAndJSONSummary(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir,
		`{"findings":`+negtestFindingsJSON+`}`)
	outDir := filepath.Join(dir, "suite")

	code, out, errOut := runNegtest("--json", "--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	var summary struct {
		CaseCount int      `json:"case_count"`
		Files     []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("summary not JSON: %v (%s)", err, out)
	}
	if summary.CaseCount != 2 {
		t.Fatalf("case_count=%d want 2", summary.CaseCount)
	}
	want := []string{
		negtest.GoTestFilename,
		negtest.ShellFilename,
		negtest.ManifestFilename,
	}
	if strings.Join(summary.Files, ",") != strings.Join(want, ",") {
		t.Fatalf("files=%v want %v", summary.Files, want)
	}
	// Summary carries names and counts only: no artefact
	// contents, endpoint paths or identities.
	for _, leak := range []string{"/api/v1/orders", "alice", "TestNegativeAuthorization"} {
		if strings.Contains(out, leak) {
			t.Fatalf("summary leaks %q: %s", leak, out)
		}
	}
}

func TestCmdNegtestOverwriteRefusalAndForce(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")
	if code, _, errOut := runNegtest("--out-dir", outDir, input); code != 0 {
		t.Fatalf("first run exit=%d stderr=%s", code, errOut)
	}

	// Tamper with one artefact and widen its permissions;
	// a plain re-run must refuse and change nothing.
	target := filepath.Join(outDir, negtest.ManifestFilename)
	if err := os.WriteFile(target, []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errOut := runNegtest("--out-dir", outDir, input)
	if code != 2 {
		t.Fatalf("overwrite exit=%d want 2", code)
	}
	if !strings.Contains(errOut, "--force") {
		t.Fatalf("refusal should name --force: %s", errOut)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "tampered" {
		t.Fatalf("refused run modified existing file: %s", data)
	}

	// --force replaces it and tightens permissions back.
	code, _, errOut = runNegtest("--force", "--out-dir", outDir, input)
	if code != 0 {
		t.Fatalf("force exit=%d stderr=%s", code, errOut)
	}
	data, err = os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) == "tampered" || len(data) == 0 {
		t.Fatal("force run did not replace existing file")
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("forced file perm=%o want 600", perm)
	}
}

func TestCmdNegtestMalformedInput(t *testing.T) {
	dir := t.TempDir()
	secret := "s3cr3t-sentinel-value"
	for _, content := range []string{
		`[{"method":"GET","url_template":"/x/` + secret + `",]`,
		`{"findings":[{"method":"GET","bogus_field":"` + secret + `"}]}`,
		`[] trailing ` + secret,
		`"` + secret + `"`,
	} {
		input := writeNegtestInput(t, dir, content)
		code, out, errOut := runNegtest(
			"--out-dir", filepath.Join(dir, "suite"), input)
		if code != 2 {
			t.Fatalf("input %q exit=%d want 2", content, code)
		}
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("error echoes input contents: %s %s", out, errOut)
		}
	}
}

func TestCmdNegtestInvalidFindingWithheld(t *testing.T) {
	dir := t.TempDir()
	secret := "s3cr3t-sentinel-value"
	input := writeNegtestInput(t, dir,
		`[{"method":"`+secret+`","url_template":"/api/v1/orders/{id}",`+
			`"object_id":"42","owner":"alice","attacker":"bob"}]`)
	code, out, errOut := runNegtest(
		"--out-dir", filepath.Join(dir, "suite"), input)
	if code != 2 {
		t.Fatalf("exit=%d want 2", code)
	}
	if strings.Contains(out+errOut, secret) {
		t.Fatalf("error echoes finding contents: %s %s", out, errOut)
	}
}

func TestCmdNegtestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	input := writeNegtestInput(t, dir, negtestFindingsJSON)
	outDir := filepath.Join(dir, "suite")
	secret := "s3cr3t-sentinel-value"

	cases := [][]string{
		{},                                  // nothing
		{input},                             // missing --out-dir
		{"--out-dir"},                       // missing value
		{"--out-dir", "--json", input},      // flag as value
		{"--out-dir", outDir},               // missing findings file
		{"--out-dir", outDir, input, input}, // extra positional
		{"--out-dir", outDir, "--out-dir", outDir, input}, // duplicate
		{"--json", "--json", "--out-dir", outDir, input},  // duplicate
		{"--force", "--force", "--out-dir", outDir, input},
		{"--bogus=" + secret, "--out-dir", outDir, input}, // unknown
		{"--out-dir", outDir, "--bogus", input},
	}
	for _, argv := range cases {
		code, out, errOut := runNegtest(argv...)
		if code != 2 {
			t.Fatalf("argv %v exit=%d want 2", argv, code)
		}
		if !strings.Contains(errOut, "usage:") {
			t.Fatalf("argv %v stderr missing usage: %s", argv, errOut)
		}
		if strings.Contains(out+errOut, secret) {
			t.Fatalf("argv %v echoes flag value: %s %s", argv, out, errOut)
		}
	}
	// No usage error may have created the output suite.
	if _, err := os.Stat(filepath.Join(outDir, negtest.GoTestFilename)); !os.IsNotExist(err) {
		t.Fatalf("usage error created artefacts (stat err=%v)", err)
	}
}

func TestCmdNegtestMissingInputFile(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runNegtest(
		"--out-dir", filepath.Join(dir, "suite"),
		filepath.Join(dir, "does-not-exist.json"))
	if code != 2 {
		t.Fatalf("exit=%d want 2", code)
	}
	if strings.Contains(errOut, "does-not-exist") {
		t.Fatalf("error echoes input path: %s", errOut)
	}
}
