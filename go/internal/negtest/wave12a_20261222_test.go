package negtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Wave12A 2026-12-22 final hardening: negtest env guard.
//
// The review3/wave3A guard refused the headline execution
// names (BASH_ENV, PATH, GOFLAGS, LD_*), but whole steering
// families still passed as canary_env / base-URL env and
// would have been exported from same-named repository
// secrets into the workflow test step: cloud/IaC credential
// namespaces (AWS_*, VAULT_*, TF_*), other CI platforms
// (CI_* GitLab job token, JENKINS_*, SYSTEM_*), language
// runtimes (NODE_*, PYTHON*, DOTNET_*), compiler/linker
// tool names a cgo build executes (LD, AR, CFLAGS), and
// archive/editor/locale steering (TAR_OPTIONS, EDITOR,
// LC_*). The generated suites also accepted any non-empty
// env value: a padded/blank attacker token is an
// unauthenticated request in disguise (the enforced leg
// passes without testing the attacker identity), identical
// owner/attacker token values test one identity against
// itself, and a canary equal to a token compares bodies
// against the wrong secret.

func wave12aFinding() Finding {
	return Finding{
		ID: "case-1", Method: "GET",
		URLTemplate: "/api/orders/{id}", ObjectID: "42",
		Owner: "alice", Attacker: "bob",
	}
}

func TestWave12aDangerousEnvFamiliesRefused(t *testing.T) {
	for _, name := range []string{
		// Cloud / IaC credential namespaces.
		"AWS_ACCESS_KEY_ID", "AWS_PROFILE", "AZURE_CLIENT_SECRET",
		"GOOGLE_APPLICATION_CREDENTIALS", "GCP_PROJECT",
		"VAULT_TOKEN", "CONSUL_HTTP_TOKEN", "TF_VAR_PASSWORD",
		"ARM_CLIENT_SECRET",
		// Other CI platforms.
		"CI_JOB_TOKEN", "CI_SERVER_URL", "JENKINS_URL",
		"BITBUCKET_TOKEN", "CIRCLE_TOKEN", "SYSTEM_ACCESSTOKEN",
		"AGENT_TEMPDIRECTORY", "GITLAB_TOKEN", "CODEBUILD_BUILD_ID",
		// Language runtimes / toolchains.
		"NODE_PATH", "NODE_EXTRA_CA_CERTS", "PYTHONINSPECT",
		"RUBYLIB_X", "PERLIO", "JAVA_HOME", "JDK_HOME",
		"DOTNET_ADDITIONAL_DEPS", "CARGO_HOME", "RUSTFLAGS",
		"CMAKE_TOOLCHAIN_FILE", "BUNDLE_GEMFILE", "GEM_HOME",
		"MAVEN_OPTS", "GRADLE_OPTS", "GOAUTH", "GODEBUG",
		"GOOS", "GOARCH", "GOCOVERDIR",
		// Compiler/linker tools and flags (cgo build).
		"LD", "AR", "NM", "OBJCOPY", "RANLIB", "STRIP",
		"CFLAGS", "CPPFLAGS", "LDFLAGS", "LDLIBS",
		// Container / cluster / agent / config lookup.
		"DOCKER_CONFIG", "DOCKER_CONTEXT", "KUBECONFIG",
		"KUBERNETES_SERVICE_HOST", "SSH_ASKPASS",
		"GNUPGHOME", "XDG_CONFIG_HOME", "SYSTEMD_PAGER",
		// Shell startup, TLS/fetch, locale, editor, archive.
		"BASH_LOADABLES_PATH", "ZSH_NAME", "OPENSSL_CONF_X",
		"SSL_CERT_FILE_X", "CURL_CA_BUNDLE_X", "WGETRC_X",
		"LC_ALL", "LANG", "TZ", "EDITOR", "VISUAL", "BROWSER",
		"TAR_OPTIONS", "GREP_OPTIONS", "INPUTRC", "HISTFILE",
		// Database credential plumbing, Windows execution.
		"PGPASSWORD", "PGPASSFILE", "MYSQL_PWD", "REDISCLI_AUTH",
		"COMSPEC", "PATHEXT", "SYSTEMROOT", "TEMP", "CI",
		"WORKSPACE", "NPM_TOKEN", "YARN_RC_FILENAME",
	} {
		f := wave12aFinding()
		f.CanaryEnv = name
		if _, err := Generate([]Finding{f}, Options{}); err == nil {
			t.Errorf("canary_env %s accepted", name)
		}
		if _, err := Generate([]Finding{wave12aFinding()},
			Options{BaseURLEnv: name}); err == nil {
			t.Errorf("base URL env %s accepted", name)
		}
		if _, err := GenerateWorkflow([]Finding{f}, WorkflowOptions{}); err == nil {
			t.Errorf("workflow canary_env %s accepted", name)
		}
	}
	// Suite-specific names stay valid: the guard must not
	// swallow ordinary operator naming.
	for _, name := range []string{
		"ORDER_CANARY", "STAGING_URL", "STAGING_BASE_URL",
		"MYAPP_CANARY_1", "APP_NEGTEST_MARKER", "BOLA_MARKER",
	} {
		f := wave12aFinding()
		f.CanaryEnv = name
		if _, err := Generate([]Finding{f},
			Options{BaseURLEnv: "MYAPP_BASE_URL"}); err != nil {
			t.Errorf("suite-specific env name %s refused: %v", name, err)
		}
	}
}

// The generated artefacts carry the runtime value guard:
// shape checks before any request, distinct-value checks,
// and no value echo in any failure message.
func TestWave12aGeneratedEnvValueGuard(t *testing.T) {
	suite, err := Generate([]Finding{wave12aFinding()}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"func negToken(", "leading/trailing whitespace",
		"control character", "same value",
		"ownerToken == attackerToken",
	} {
		if !strings.Contains(suite.GoTest, want) {
			t.Errorf("generated Go suite missing env guard %q", want)
		}
	}
	for _, want := range []string{
		"[[:cntrl:]]", "env-guard",
		"owner and attacker tokens hold the same value",
		"bearer token env var BOLA_NEGTEST_TOKEN_BOB contains whitespace",
	} {
		if !strings.Contains(suite.ShellScript, want) {
			t.Errorf("generated shell suite missing env guard %q", want)
		}
	}
}

// Runtime proof for the shell suite (the Go suite's guard
// is the same logic in negEnv/negToken): against an
// enforced server, a padded attacker token, identical
// owner/attacker tokens, and a control-character canary
// must each FAIL the run — before wave12A the padded-token
// run passed vacuously — and no secret value is echoed.
func TestWave12aShellEnvGuardRuns(t *testing.T) {
	shBin, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX sh available")
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl not available to execute the generated script")
	}
	suite := mustGenerate(t, runFindings(), Options{})
	dir := t.TempDir()
	script := filepath.Join(dir, ShellFilename)
	if err := os.WriteFile(script, []byte(suite.ShellScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(shBin, "-n", script).CombinedOutput(); err != nil {
		t.Fatalf("generated shell script fails sh -n: %v\n%s", err, out)
	}
	srv := runServer(t, false)
	run := func(extraEnv []string) (string, error) {
		cmd := exec.Command(shBin, script)
		cmd.Env = append(runEnv(srv.URL), extraEnv...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// Baseline: enforced server, well-formed env, passes.
	if out, err := run(nil); err != nil {
		t.Fatalf("baseline shell run failed: %v\n%s", err, out)
	}
	cases := []struct {
		name string
		env  []string
	}{
		{"padded attacker token", []string{"BOLA_NEGTEST_TOKEN_BOB= " + runAttackToken}},
		{"blank attacker token", []string{"BOLA_NEGTEST_TOKEN_BOB=   "}},
		{"identical tokens", []string{"BOLA_NEGTEST_TOKEN_BOB=" + runOwnerToken}},
		{"control canary", []string{"BOLA_NEGTEST_CANARY_GET_API_V1_ORDERS_ID=" + runCanary + "\n"}},
		{"canary equals token", []string{"BOLA_NEGTEST_CANARY_GET_API_V1_ORDERS_ID=" + runOwnerToken}},
	}
	for _, tc := range cases {
		out, err := run(tc.env)
		if err == nil {
			t.Errorf("%s: shell suite passed; env guard would not catch it:\n%s", tc.name, out)
		}
		if strings.Contains(out, runOwnerToken) || strings.Contains(out, runAttackToken) ||
			strings.Contains(out, runCanary) {
			t.Errorf("%s: shell suite echoed a secret value:\n%s", tc.name, out)
		}
	}
}
