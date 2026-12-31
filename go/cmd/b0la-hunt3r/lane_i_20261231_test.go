package main

// Lane I (2026-12-31, wave 3): regression for the
// wave-1 credential-scan false positive that refused
// legitimate evidence packs, plus arg-hardening shapes
// waves 8/12 did not pin (legacy front end, glued bool
// values, "--" terminators, case sensitivity).
//
// Root cause of the pack refusal: the real replay.sh
// template emits an explicitly empty Authorization
// header for the unauthenticated control leg
// (-H "Authorization:"), and packverify's credential
// assignment scan read the closing quote after the
// colon as the opening quote of the value, swallowing
// the rest of the script as a "credential". Lane F's
// clean-fixture replay script carried only the
// $ENV_VAR header, so the empty-header leg was never
// scanned. The fix must keep refusing real values in
// the same shapes (positive controls below).

import (
	"bytes"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/packverify"
)

// Fixture credential value assembled at runtime; no
// credential-shaped literal is stored in this file.
func laneIFake() string { return "lane" + "i-fixture-9f3" }

func TestLaneIEmptyAuthorizationHeaderArtefactClean(t *testing.T) {
	clean := map[string]string{
		"empty double-quoted header": "#!/bin/sh\n" +
			"curl -sS -i -X GET \\\n" +
			"  -H \"Authorization:\" \\\n" +
			"  -- 'http://127.0.0.1:3000/notes/1'\n" +
			"echo \"== leg 4 ==\"\n",
		"empty single-quoted header": "#!/bin/sh\n" +
			"curl -sS -i -X GET \\\n" +
			"  -H 'Authorization:' \\\n" +
			"  -- 'http://127.0.0.1:3000/notes/1'\n",
		"space before closing quote": "curl -H \"Authorization: \" \\\n" +
			"  -- 'http://127.0.0.1:3000/notes/1'\n" +
			"echo \"done\"\n",
		"env placeholder header": "curl -H \"Authorization: $B0LA_ACCESSED_AS_AUTH\" " +
			"'http://127.0.0.1:3000/notes/1'\n",
		"empty json token":     `{"token":""}` + "\n",
		"empty json token sp":  `{"token": ""}` + "\n",
		"redacted json token":  `{"token":"REDACTED"}` + "\n",
		"bare empty header nl": "Authorization:\nX-Test: 1\n",
		"quoted redacted":      "curl -H \"Authorization: REDACTED\" x\n",
		"quoted bearer env":    "curl -H \"Authorization: Bearer $B0LA_ACCESSED_AS_AUTH\" x\n",
		"single-quoted env":    "curl -H 'Authorization: $B0LA_ACCESSED_AS_AUTH' x\n",
	}
	for name, body := range clean {
		if problem := packverify.ArtefactContentProblem(
			"replay.sh", []byte(body)); problem != "" {
			t.Errorf("%s: clean artefact refused: %s", name, problem)
		}
	}

	// Positive controls: a real value in the same
	// shapes must still be refused — the empty-header
	// exemption must not weaken credential refusal.
	fake := laneIFake()
	dirty := map[string]string{
		"quoted bearer header": "curl -H \"Authorization: Bearer " + fake + "\" x\n",
		"quoted bare header":   "curl -H \"Authorization: " + fake + "\" x\n",
		"single-quoted bearer": "curl -H 'Authorization: Bearer " + fake + "' x\n",
		"json token value":     `{"token":"` + fake + `"}` + "\n",
		"shell assignment":     "token=\"" + fake + "\"\n",
		"header after empty one": "curl -H \"Authorization:\" x\n" +
			"curl -H \"Authorization: Bearer " + fake + "\" y\n",
		"quoted basic header": "curl -H \"Authorization: Basic " + fake + "\" x\n",
		"single-quoted token": "note: 'token: " + fake + "'\n",
		"quoted password":     "note: \"password: " + fake + "\"\n",
	}
	for name, body := range dirty {
		if problem := packverify.ArtefactContentProblem(
			"replay.sh", []byte(body)); problem == "" {
			t.Errorf("%s: credential artefact accepted", name)
		}
	}
}

// The legacy front end scope-checks a single bare
// target. Two positionals used to keep only the last,
// so an out-of-scope first target (or a mistyped
// subcommand) was silently dropped and the run
// reported the second target in scope.
func TestLaneILegacyMultipleTargetsRefused(t *testing.T) {
	secret := "lane" + "i-secret-7c1"
	for _, args := range [][]string{
		{"https://example.com", "http://127.0.0.1:3000"},
		{"http://127.0.0.1:3000", "https://example.com"},
		{"analze", "../../../examples/sample-export.json"},
		{"http://127.0.0.1:3000", "http://127.0.0.1:3000/?token=" + secret},
	} {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
		if strings.Contains(out, "Target in scope") {
			t.Errorf("%v reported a target in scope", args)
		}
		if strings.Contains(out+errOut, secret) {
			t.Errorf("%v echoed the second argument", args)
		}
	}
	// Positive controls: one target still scope-checks,
	// and no args still prints usage.
	if code, out, _ := runCLI("http://127.0.0.1:3000"); code != 0 ||
		!strings.Contains(out, "Target in scope") {
		t.Errorf("single in-scope target: exit=%d", code)
	}
	if code, _, errOut := runCLI("https://example.com"); code != 2 ||
		!strings.Contains(errOut, "REFUSED") {
		t.Errorf("single out-of-scope target: exit=%d stderr=%q", code, errOut)
	}
}

// --version takes no further arguments; trailing junk
// used to be silently ignored.
func TestLaneIVersionRejectsExtraArgs(t *testing.T) {
	secret := "lane" + "i-secret-7c1"
	for _, args := range [][]string{
		{"--version", "extra"},
		{"-version", "--bogus=" + secret},
		{"--version", "http://127.0.0.1:3000"},
	} {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
		if strings.Contains(out+errOut, secret) {
			t.Errorf("%v echoed the extra argument value", args)
		}
	}
	for _, args := range [][]string{{"--version"}, {"-version"}} {
		if code, out, _ := runCLI(args...); code != 0 ||
			!strings.Contains(out, version) {
			t.Errorf("%v exit=%d, want version", args, code)
		}
	}
}

// parseFlags shapes waves 8/12 did not pin: a glued
// value on a bool flag, the "--" terminator, single-
// dash and positional arguments, and flag-name case
// are all usage errors; a spaced single-dash value
// and a glued value starting with "=" still parse
// (free-form bodies/labels).
func TestLaneIParseFlagsShapes(t *testing.T) {
	bad := [][]string{
		{"--allow-writes=true"},
		{"--allow-writes=false"},
		{"--allow-writes="},
		{"--"},
		{"--", "--owner", "alice"},
		{"-x"},
		{"positional"},
		{"--Owner=alice"},
		{"--owner", "alice", "extra"},
		{"--owner"},
	}
	for _, argv := range bad {
		var stderr bytes.Buffer
		if _, ok := parseFlags(argv, []string{"--owner"},
			[]string{"--allow-writes"}, "usage: test", &stderr); ok {
			t.Errorf("parseFlags %v accepted, want usage error", argv)
		}
		if !strings.Contains(stderr.String(), "usage:") {
			t.Errorf("parseFlags %v stderr missing usage: %q",
				argv, stderr.String())
		}
	}
	good := []struct {
		argv []string
		want string
	}{
		{[]string{"--owner", "-alice"}, "-alice"},
		{[]string{"--owner==alice"}, "=alice"},
		{[]string{"--owner", "alice", "--allow-writes"}, "alice"},
	}
	for _, tc := range good {
		var stderr bytes.Buffer
		fs, ok := parseFlags(tc.argv, []string{"--owner"},
			[]string{"--allow-writes"}, "usage: test", &stderr)
		if !ok {
			t.Errorf("parseFlags %v refused: %s", tc.argv, stderr.String())
			continue
		}
		if fs.values["--owner"] != tc.want {
			t.Errorf("parseFlags %v owner=%q want %q",
				tc.argv, fs.values["--owner"], tc.want)
		}
	}
}

// CLI-level terminator/case shapes: "--" is not a
// terminator anywhere (it is an unknown flag), and
// subcommand names are case-sensitive (an upper-case
// name falls to the legacy scope check and refuses,
// never runs the command).
func TestLaneICLITerminatorAndCase(t *testing.T) {
	sample := "../../../examples/sample-export.json"
	spec := "../../../examples/sample-spec.json"
	bad := [][]string{
		{"analyze", "--", sample},
		{"coverage", "--spec", spec, "--", sample},
		{"lab-recipes", "--"},
		{"lab-recipes", "extra-positional"},
		{"lab-recipes", "--lab"},
		{"ANALYZE", sample},
		{"Analyze"},
		{" analyze"},
	}
	for _, args := range bad {
		code, out, _ := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
	}
	// Positive controls for the same commands.
	for _, args := range [][]string{
		{"analyze", sample},
		{"coverage", "--spec", spec, sample},
		{"lab-recipes"},
	} {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
	}
}

// Single-file commands refuse an extra positional
// (never silently lint/validate only the first file),
// glued bool values are usage errors there too, and
// the --json flag may follow the file where the
// command's parser is order-insensitive.
func TestLaneISingleFileCommandsExtraPositional(t *testing.T) {
	ex := "../../../examples/"
	bad := [][]string{
		{"validate-config", ex + "identities.example.yaml", "extra"},
		{"proof-contract", ex + "proof-contract-example.json", "extra"},
		{"calibrate", ex + "calibrate-truth.json",
			ex + "calibrate-signals.json", "extra"},
		{"calibrate", ex + "calibrate-truth.json"},
		{"taxonomy", ex + "taxonomy-findings-sample.json", "extra"},
		{"taxonomy", "--json=true", ex + "taxonomy-findings-sample.json"},
		{"report-lint", ex + "reportlint-sample.json", "extra"},
		{"report-lint", "--json=true", ex + "reportlint-sample.json"},
		{"soft200-judge", ex + "soft200-responses-sample.json", "extra"},
		{"soft200-judge", "--json=true",
			ex + "soft200-responses-sample.json"},
		{"profile-diff", ex + "profile-diff-a.json"},
		{"profile-diff", ex + "profile-diff-a.json",
			ex + "profile-diff-b.json", "extra"},
	}
	for _, args := range bad {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
		if !strings.Contains(errOut, "usage:") {
			t.Errorf("%v stderr missing usage: %q", args, errOut)
		}
	}
	good := [][]string{
		{"validate-config", ex + "identities.example.yaml"},
		{"proof-contract", ex + "proof-contract-example.json"},
		{"calibrate", ex + "calibrate-truth.json",
			ex + "calibrate-signals.json"},
		{"taxonomy", ex + "taxonomy-findings-sample.json", "--json"},
		{"report-lint", ex + "reportlint-sample.json", "--json"},
		{"soft200-judge", ex + "soft200-responses-sample.json", "--json"},
		{"profile-diff", "--content-type", "application/json",
			ex + "profile-diff-a.json", ex + "profile-diff-b.json"},
	}
	for _, args := range good {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
	}
}

// House rule (wave 12): value flags accept
// --name=value. verify-pack and profile-diff still
// refused the glued form while every parseFlags /
// parseSpecFlag command accepts it. Glued bool
// values and empty glued values stay usage errors,
// and a flag given glued then spaced is a duplicate.
func TestLaneIGluedValueFlagsVerifyPackProfileDiff(t *testing.T) {
	ex := "../../../examples/"
	keyOut := t.TempDir() + "/key.json"
	if code, _, errOut := runCLI("verify-pack", "--keygen",
		"--key-out="+keyOut); code != 0 {
		t.Errorf("verify-pack glued --key-out exit=%d stderr=%s",
			code, errOut)
	}
	// Glued signature/pubkey parse (the check itself
	// then fails on the missing file, exit 1, never
	// a usage error).
	code, _, errOut := runCLI("verify-pack",
		"--signature="+t.TempDir()+"/missing.sig",
		"--pubkey=abcd", ex+"verify-pack-sample")
	if code == 2 || strings.Contains(errOut, "usage:") {
		t.Errorf("verify-pack glued signature/pubkey exit=%d stderr=%s",
			code, errOut)
	}
	for _, args := range [][]string{
		{"verify-pack", "--keygen", "--key-out="},
		{"verify-pack", "--keygen", "--key-out=" + keyOut,
			"--key-out", keyOut},
		{"verify-pack", "--json=true", ex + "verify-pack-sample"},
		{"profile-diff", "--content-type=",
			ex + "profile-diff-a.json", ex + "profile-diff-b.json"},
		{"profile-diff", "--profile=json", "--profile", "text",
			ex + "profile-diff-a.json", ex + "profile-diff-b.json"},
		{"profile-diff", "--json=true",
			ex + "profile-diff-a.json", ex + "profile-diff-b.json"},
	} {
		code, out, errOut := runCLI(args...)
		if code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d want usage error (stdout: %.120s)",
				args, code, out)
		}
	}
	for _, args := range [][]string{
		{"profile-diff", "--content-type=application/json",
			ex + "profile-diff-a.json", ex + "profile-diff-b.json"},
		{"profile-diff", "--profile=json",
			"--baseline=" + ex + "profile-diff-a.json",
			"--baseline", ex + "profile-diff-b.json",
			"--baseline=" + ex + "profile-diff-a.json",
			ex + "profile-diff-a.json", ex + "profile-diff-b.json"},
	} {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
	}
}

// Same glued-form gap in negtest, autorize-import
// and round2-plan --shape: their value flags refused
// --name=value while the house rule accepts it.
func TestLaneIGluedValueFlagsNegtestAutorizeRound2(t *testing.T) {
	ex := "../../../examples/"
	suite := t.TempDir() + "/suite"
	good := [][]string{
		{"negtest", "--out-dir=" + suite,
			ex + "negtest-findings-sample.json"},
		{"autorize-import",
			"--truth=" + ex + "autorize-ground-truth-sample.json",
			ex + "autorize-verdicts-sample.csv"},
		{"round2-plan", "--shape", "--method=GET",
			"--path=/notes/1"},
		{"round2-plan", "--shape", "--method", "GET",
			"--path=/notes/1", "--content-type=application/json",
			"--body-kind=json"},
	}
	for _, args := range good {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
	}
	bad := [][]string{
		{"negtest", "--out-dir=", ex + "negtest-findings-sample.json"},
		{"negtest", "--out-dir=" + suite, "--out-dir", suite,
			ex + "negtest-findings-sample.json"},
		{"negtest", "--json=true", "--out-dir", suite,
			ex + "negtest-findings-sample.json"},
		{"autorize-import", "--truth=",
			ex + "autorize-verdicts-sample.csv"},
		{"autorize-import",
			"--truth=" + ex + "autorize-ground-truth-sample.json",
			"--truth", ex + "autorize-ground-truth-sample.json",
			ex + "autorize-verdicts-sample.csv"},
		{"autorize-import", "--json=true",
			ex + "autorize-verdicts-sample.csv"},
		{"round2-plan", "--shape", "--method=", "--path=/notes/1"},
		{"round2-plan", "--shape", "--method=GET",
			"--method", "POST", "--path=/notes/1"},
		{"round2-plan", "--shape", "--json=true",
			"--method=GET", "--path=/notes/1"},
	}
	for _, args := range bad {
		code, out, _ := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
	}
}

// draft-plan / evidence-index / mutate-plan parsers
// silently overwrote duplicate value flags, swallowed
// a flag-like value as the value, refused the glued
// form, and evidence-index kept only the last of
// several pack directories.
func TestLaneIReportCmdParsersHardened(t *testing.T) {
	ex := "../../../examples/"
	sample := ex + "sample-export.json"
	good := [][]string{
		{"draft-plan", "--owner=alice", sample},
		{"draft-plan", "--owner", "alice", "--peer=bob", sample},
		{"evidence-index", ex + "verify-pack-sample"},
		{"evidence-index", "--out=" + t.TempDir() + "/index.md",
			ex + "verify-pack-sample"},
		{"mutate-plan", "--owner-id=42", "--other-id=43", sample},
	}
	for _, args := range good {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
	}
	bad := [][]string{
		{"draft-plan", "--owner", "alice", "--owner", "carol", sample},
		{"draft-plan", "--owner=alice", "--owner", "carol", sample},
		{"draft-plan", "--owner", "--peer", "bob", sample},
		{"draft-plan", "--owner=", sample},
		{"draft-plan", "--owner", "alice", "--out=", sample},
		{"evidence-index", ex + "verify-pack-sample",
			ex + "verify-pack-sample"},
		{"evidence-index", "--out", "a.md", "--out", "b.md",
			ex + "verify-pack-sample"},
		{"evidence-index", "--out", "--bogus",
			ex + "verify-pack-sample"},
		{"mutate-plan", "--owner-id", "42", "--owner-id", "44",
			"--other-id", "43", sample},
		{"mutate-plan", "--owner-id", "--other-id", "43", sample},
		{"mutate-plan", "--owner-id=42", "--other-id=", sample},
		{"mutate-plan", "--include-type-confusion",
			"--include-type-confusion",
			"--owner-id", "42", "--other-id", "43", sample},
		{"mutate-plan", "--include-type-confusion=true",
			"--owner-id", "42", "--other-id", "43", sample},
	}
	for _, args := range bad {
		code, out, errOut := runCLI(args...)
		if code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d want usage error (stdout: %.120s)",
				args, code, out)
		}
	}
}

// login / record / import-har parsers had the same
// pre-wave-12 shape: duplicate value flags silently
// overwrote, a flag-like value was swallowed as the
// value, and the glued form was refused.
func TestLaneILoginRecordImportHarParsersHardened(t *testing.T) {
	missing := t.TempDir() + "/missing.yaml"
	har := writeMainTemp(t, "cap.har", goodHar)
	// Glued forms parse: the run gets past argument
	// parsing and fails later on the missing flows
	// file, with no usage line.
	for _, args := range [][]string{
		{"login", "--flows=" + missing, "--creds=" + missing,
			"--out=" + t.TempDir() + "/ids.yaml"},
		{"record", "--flows=" + missing, "--creds=" + missing,
			"--out-dir=" + t.TempDir(), "--workers=2",
			"http://127.0.0.1:3000/"},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 || strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d stderr=%q, want post-parse failure",
				args, code, errOut)
		}
	}
	out := t.TempDir() + "/export.json"
	if code, _, errOut := runCLI("import-har", har,
		"--as=alice", "--out="+out); code != 0 {
		t.Errorf("import-har glued exit=%d stderr=%s", code, errOut)
	}
	bad := [][]string{
		{"login", "--flows", "a.yaml", "--flows", "b.yaml",
			"--creds", "c.yaml", "--out", "o.yaml"},
		{"login", "--flows", "--creds", "c.yaml", "--out", "o.yaml"},
		{"login", "--flows=", "--creds", "c.yaml", "--out", "o.yaml"},
		{"record", "--flows", "a.yaml", "--flows", "b.yaml",
			"--creds", "c.yaml", "--out-dir", "out",
			"http://127.0.0.1:3000/"},
		{"record", "--flows", "a.yaml", "--creds", "c.yaml",
			"--out-dir", "out", "--workers", "2", "--workers", "3",
			"http://127.0.0.1:3000/"},
		{"record", "--flows", "a.yaml", "--creds", "c.yaml",
			"--out-dir", "out", "--headers", "--headers",
			"http://127.0.0.1:3000/"},
		{"record", "--flows", "a.yaml", "--creds", "c.yaml",
			"--out-dir", "out", "--workers=",
			"http://127.0.0.1:3000/"},
		{"import-har", har, "--as", "alice", "--as", "bob",
			"--out", out},
		{"import-har", har, "--as", "--out", out},
		{"import-har", har, "--as=alice", "--out=", "--headers",
			"--headers"},
	}
	for _, args := range bad {
		code, stdout, errOut := runCLI(args...)
		if code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d want usage error (stdout: %.120s)",
				args, code, stdout)
		}
	}
}

// gql-live / delete-live value flags refused the
// glued form too.
func TestLaneIGluedValueFlagsLiveLabs(t *testing.T) {
	if code, out, errOut := runCLI("delete-live",
		"--list-modes"); code != 0 || out == "" {
		t.Errorf("delete-live --list-modes exit=%d stderr=%s",
			code, errOut)
	}
	// Glued --mode parses: unknown mode is the
	// post-parse error, not usage.
	for _, args := range [][]string{
		{"delete-live", "--mode=bogus"},
		{"gql-live", "--mode=bogus"},
		{"gql-live", "--port=99999", "--serve"},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 || strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d stderr=%q, want post-parse failure",
				args, code, errOut)
		}
	}
	bad := [][]string{
		{"delete-live", "--mode="},
		{"delete-live", "--mode=vulnerable", "--mode", "defended"},
		{"delete-live", "--json=true", "--list-modes"},
		{"gql-live", "--mode="},
		{"gql-live", "--mode=defended", "--mode", "partial"},
		{"gql-live", "--json=true"},
		{"gql-live", "--owner=", "--dvga-url=http://127.0.0.1:9/"},
	}
	for _, args := range bad {
		code, out, errOut := runCLI(args...)
		if code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d want usage error (stdout: %.120s)",
				args, code, out)
		}
	}
}

// Spec-only and single-file inventory commands:
// glued --spec parses, a stray positional refuses,
// and a flag-like plan-lint argument is a withheld
// path error, never echoed.
func TestLaneISpecOnlyAndPlanLintArgs(t *testing.T) {
	ex := "../../../examples/"
	good := [][]string{
		{"depgraph", "--spec=" + ex + "sample-spec.json"},
		{"spec-security", "--spec=" + ex + "sample-spec.json"},
		{"auth-asym", "--spec=" + ex + "sample-spec.json"},
		{"jwt-claims", ex + "identities.example.yaml"},
		{"plan-lint", ex + "authz-matrix-function-plan.json"},
	}
	for _, args := range good {
		if code, _, errOut := runCLI(args...); code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
	}
	bad := [][]string{
		{"depgraph", "--spec", ex + "sample-spec.json", "extra"},
		{"spec-security", "--spec=" + ex + "sample-spec.json", "extra"},
		{"auth-asym", "--spec", ex + "sample-spec.json",
			"--spec", ex + "sample-spec.json"},
		{"jwt-claims", ex + "identities.example.yaml", "extra"},
		{"jwt-claims"},
	}
	for _, args := range bad {
		code, out, errOut := runCLI(args...)
		if code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d want usage error (stdout: %.120s)",
				args, code, out)
		}
	}
	secret := "lane" + "i-secret-7c1"
	code, out, errOut := runCLI("plan-lint", "--bogus="+secret)
	if code != 2 || strings.Contains(out+errOut, secret) {
		t.Errorf("plan-lint flag-like exit=%d echoed=%v",
			code, strings.Contains(out+errOut, secret))
	}
}
