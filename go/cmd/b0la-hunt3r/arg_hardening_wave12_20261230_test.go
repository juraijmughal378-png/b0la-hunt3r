package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

// Wave 12 (2026-12-30) second arg-parsing pass, for the
// commands wave 8 did not cover: the shared parseFlags
// commands (plant-canary, verify-write, verify-action,
// authz-matrix, lab-recipes), replay, gql-paths,
// ml-export, ml-rank, similarity-bench, the --spec
// commands (coverage et al. via parseSpecFlag), analyze,
// signals and safety-policy. Same house rules as wave 8:
// duplicate flags are usage errors (repeatable flags stay
// repeatable), value flags accept --name=value, a spaced
// flag-like or empty value is a missing value, and an
// unknown flag's value is never echoed. Usage text is
// unchanged. One deliberate exception: in parseFlags a
// glued value may itself start with "--" (e.g.
// --body=--literal), because the "=" form is unambiguous
// and bodies/expectations are free-form.
func TestArgHardeningWave12(t *testing.T) {
	sample := "../../../examples/sample-export.json"
	gql := "../../../examples/graphql-sample-export.json"
	spec := "../../../examples/sample-spec.json"
	missing := filepath.Join(t.TempDir(), "missing.json")
	sarifA := filepath.Join(t.TempDir(), "a.sarif")
	sarifB := filepath.Join(t.TempDir(), "b.sarif")

	bad := [][]string{
		// Shared parseFlags via lab-recipes / verify-action
		// / authz-matrix.
		{"lab-recipes", "--lab", "a", "--lab", "b"},
		{"lab-recipes", "--lab="},
		{"lab-recipes", "--lab", "--bogus"},
		{"lab-recipes", "--bogus=wave12secret"},
		{"verify-action", "--identities", missing, "--admin", "alice",
			"--as", "bob", "--url", "http://127.0.0.1/",
			"--allow-writes", "--allow-writes"},
		{"verify-action", "--identities", missing, "--admin", "alice",
			"--admin", "carol", "--as", "bob", "--url", "http://127.0.0.1/"},
		{"authz-matrix", "--identities", missing, "--owner", "alice",
			"--owner", "carol", "--as", "bob", "--allow-writes",
			"--plan", missing},
		// replay: duplicate value/bool, flag-like and empty
		// values, unknown with glued secret.
		{"replay", "--identities", missing, "--owner", "alice",
			"--owner", "carol", "--as", "bob", sample},
		{"replay", "--identities", missing, "--owner", "alice",
			"--as", "bob", "--allow-writes", "--allow-writes", sample},
		{"replay", "--identities", missing, "--owner", "--as", "bob", sample},
		{"replay", "--identities", missing, "--owner=", "--as", "bob", sample},
		{"replay", "--bogus=wave12secret", sample},
		// gql-paths: duplicate --type, flag-like --type
		// value, empty glued --fields, unknown.
		{"gql-paths", "--type", "A", "--type", "B", gql},
		{"gql-paths", "--type", "--fields", gql},
		{"gql-paths", "--fields=", gql},
		{"gql-paths", "--bogus=wave12secret", gql},
		// ml-export: duplicate value/bool, flag-like numeric
		// value, empty glued --out.
		{"ml-export", "--rows", "10", "--rows=20"},
		{"ml-export", "--v2", "--v2", "--rows", "10"},
		{"ml-export", "--rows", "--seed", "5"},
		{"ml-export", "--rows", "10", "--out="},
		{"ml-export", "--bogus=wave12secret"},
		// ml-rank: duplicate, flag-like, empty glued.
		{"ml-rank", "--weights", missing, "--owner", "alice",
			"--owner", "carol", "--other", "bob", sample},
		{"ml-rank", "--weights", missing, "--owner", "--other", "bob", sample},
		{"ml-rank", "--weights=", "--owner", "alice", "--other", "bob", sample},
		// similarity-bench: duplicate across both forms.
		{"similarity-bench", "--iterations", "2", "--iterations=3"},
		// --spec commands via coverage: duplicate, flag-like
		// value swallowing the next flag.
		{"coverage", "--spec", spec, "--spec", spec, sample},
		{"coverage", "--spec", "--bogus", sample},
		{"coverage", "--spec=", sample},
		// analyze: duplicate/empty --sarif, unknown flag.
		{"analyze", "--sarif", sarifA, "--sarif", sarifB, sample},
		{"analyze", "--sarif=", sample},
		{"analyze", "--bogus=wave12secret", sample},
		// signals: duplicate bool and value flags.
		{"signals", "--json", "--json", sample},
		{"signals", "--spec", spec, "--spec", spec, sample},
		{"signals", "--bogus=wave12secret", sample},
		// safety-policy: flag-like/empty --allow value.
		{"safety-policy", "--allow", "--bogus", sample},
		{"safety-policy", "--allow=", sample},
	}
	for _, args := range bad {
		code, out, errOut := runCLI(args...)
		if code != 2 {
			t.Errorf("%v exit=%d want 2 (stdout: %.120s)", args, code, out)
		}
		if out != "" {
			t.Errorf("%v stdout not empty on usage error: %.120s", args, out)
		}
		if !strings.Contains(errOut, "usage:") {
			t.Errorf("%v stderr missing usage: %q", args, errOut)
		}
		if strings.Contains(out+errOut, "wave12secret") {
			t.Errorf("%v echoed unknown-flag value", args)
		}
	}

	// Positive controls: single flags, = forms, repeatable
	// flags repeated.
	sarif := filepath.Join(t.TempDir(), "ok.sarif")
	good := [][]string{
		{"lab-recipes"},
		{"coverage", "--spec=" + spec, sample},
		{"coverage", "--spec", spec, sample},
		{"analyze", sample},
		{"analyze", "--sarif=" + sarif, sample},
		{"signals", "--json", sample},
		{"signals", "--spec=" + spec, sample},
		{"safety-policy", "--allow=example.test", sample},
		{"safety-policy", "--allow", "a.test", "--allow", "b.test", sample},
		{"gql-paths", "--fields=id", "--fields", "body", gql},
		{"gql-paths", "--type=User", gql},
		{"ml-export", "--rows=10"},
		{"ml-export", "--v2", "--rows", "10"},
		{"ml-rank", "--weights=../../../labs/ml/bola-rank-weights.json",
			"--owner=alice", "--other=bob", sample},
		{"similarity-bench", "--iterations=2"},
	}
	for _, args := range good {
		code, out, errOut := runCLI(args...)
		if code != 0 {
			t.Errorf("%v exit=%d want 0 (stderr: %s)", args, code, errOut)
		}
		if out == "" {
			t.Errorf("%v stdout empty on success", args)
		}
	}

	// Glued forms parse in the traffic commands too: the
	// run gets past argument parsing and fails later on
	// the missing identities file, with no usage line.
	for _, args := range [][]string{
		{"verify-action", "--identities=" + missing, "--admin=alice",
			"--as=bob", "--url=http://127.0.0.1/"},
		{"replay", "--identities=" + missing, "--owner=alice",
			"--as=bob", "--allow=a.test", "--allow", "b.test", sample},
	} {
		code, _, errOut := runCLI(args...)
		if code != 2 || strings.Contains(errOut, "usage:") {
			t.Errorf("%v exit=%d stderr=%q, want post-parse failure",
				args, code, errOut)
		}
	}

	// parseFlags directly: repeatable --allow/--header
	// stay repeatable and a glued free-form value may
	// start with "--".
	var stderr bytes.Buffer
	fs, ok := parseFlags(
		[]string{"--owner=alice", "--allow=a.test", "--allow", "b.test",
			"--header", "Accept: application/json",
			"--header=X-Test: 1", "--body=--literal", "--allow-writes"},
		[]string{"--owner", "--allow", "--header", "--body"},
		[]string{"--allow-writes"}, "usage: test", &stderr)
	if !ok {
		t.Fatalf("parseFlags positive control refused: %s", stderr.String())
	}
	if fs.values["--owner"] != "alice" || fs.values["--body"] != "--literal" ||
		len(fs.allow) != 2 || len(fs.headers) != 2 || !fs.bools["--allow-writes"] {
		t.Fatalf("parseFlags positive control parsed wrong: %+v", fs)
	}
}
