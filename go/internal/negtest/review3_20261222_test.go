package negtest

import (
	"strings"
	"testing"
)

func review3Finding() Finding {
	return Finding{
		ID: "case-1", Method: "GET",
		URLTemplate: "/api/orders/{id}", ObjectID: "42",
		Owner: "alice", Attacker: "bob",
	}
}

// Review3 2026-12-22: canary_env / base-URL env names land
// in the workflow step env block (populated from secrets)
// and the generated suites' environments. Execution-
// steering names are an injection, not a configuration.
func TestReview3DangerousEnvNamesRefused(t *testing.T) {
	for _, name := range []string{
		"BASH_ENV", "PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
		"GOFLAGS", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN",
		"RUNNER_TEMP", "GIT_SSH_COMMAND", "NODE_OPTIONS",
		"PYTHONSTARTUP", "ENV", "ZDOTDIR", "IFS",
	} {
		f := review3Finding()
		f.CanaryEnv = name
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("canary_env %s accepted", name)
		}
		if _, err := GenerateWorkflow([]Finding{f}, WorkflowOptions{}); err == nil {
			t.Errorf("workflow canary_env %s accepted", name)
		}
		if _, err := Generate([]Finding{review3Finding()},
			Options{BaseURLEnv: name}); err == nil {
			t.Errorf("base URL env %s accepted", name)
		}
	}
	// Suite-specific names stay valid.
	f := review3Finding()
	f.CanaryEnv = "ORDER_CANARY"
	if _, err := Generate([]Finding{f},
		Options{BaseURLEnv: "STAGING_URL"}); err != nil {
		t.Errorf("suite-specific env names refused: %v", err)
	}
}

// A canary env aliasing a token/base env makes the suite
// compare bodies against the wrong secret.
func TestReview3EnvCollisionsRefused(t *testing.T) {
	for _, name := range []string{
		"BOLA_NEGTEST_TOKEN_ALICE", // owner token env
		"BOLA_NEGTEST_TOKEN_BOB",   // attacker token env
		"BOLA_NEGTEST_BASE_URL",    // default base env
	} {
		f := review3Finding()
		f.CanaryEnv = name
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("canary_env collision %s accepted", name)
		}
	}
	if _, err := Generate([]Finding{review3Finding()},
		Options{BaseURLEnv: "BOLA_NEGTEST_TOKEN_ALICE"}); err == nil {
		t.Error("base env colliding with token env accepted")
	}
	// Sharing one canary across cases stays allowed.
	a, b := review3Finding(), review3Finding()
	b.ID, b.ObjectID = "case-2", "43"
	a.CanaryEnv, b.CanaryEnv = "SHARED_CANARY", "SHARED_CANARY"
	if _, err := Generate([]Finding{a, b}, Options{}); err != nil {
		t.Errorf("shared canary env refused: %v", err)
	}
}

// Generated artefacts: curl must not glob the env-supplied
// base URL, and the Go suite must not echo the base URL
// value (it can carry userinfo credentials) into CI logs.
func TestReview3GeneratedArtefactHardening(t *testing.T) {
	suite, err := Generate([]Finding{review3Finding()}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(suite.ShellScript, "--globoff") {
		t.Error("shell suite missing curl --globoff")
	}
	if strings.Contains(suite.GoTest, "is not an http(s) base URL\", negBaseURLEnv, base") ||
		strings.Contains(suite.GoTest, "%s=%q is not an http(s) base URL") {
		t.Error("generated Go suite echoes the base URL value")
	}
	if !strings.Contains(suite.GoTest, "value withheld") {
		t.Error("generated Go suite missing withheld-value message")
	}
}
