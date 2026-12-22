package negtest

import (
	"fmt"
	"strings"
)

// Env-name guard (review3 2026-12-22).
//
// CanaryEnv and BaseURLEnv are operator-chosen names that
// end up in three execution contexts: the generated Go
// suite's environment, the shell script's environment, and
// — critically — the GitHub Actions workflow's step env
// block, populated from repository secrets. A syntactically
// valid name can still be an injection: canary_env
// "BASH_ENV" makes the workflow export a secret-named
// BASH_ENV into the test step's shell (a startup script
// path, executed with the bearer tokens in scope), "PATH"
// or "GOFLAGS" (-exec=...) steer what the step runs, and
// "LD_PRELOAD" loads code into every process. Names that
// steer execution, the toolchain, the dynamic loader or
// the CI platform are therefore refused outright; suite
// values belong in suite-specific names (the defaults and
// ORDER_CANARY-style names stay valid).
//
// Collisions are the quieter half: a canary env equal to a
// token env (or the base-URL env) makes the generated
// suite compare response bodies against a bearer token /
// URL instead of the planted marker — a check that can
// pass or fail for entirely the wrong reason while looking
// configured. Those are refused too. Sharing one canary
// env across cases stays allowed (one planted marker).

var dangerousEnvNames = map[string]bool{
	// Shell / process execution.
	"PATH": true, "HOME": true, "SHELL": true, "ENV": true,
	"BASH_ENV": true, "ZDOTDIR": true, "IFS": true,
	"CDPATH": true, "GLOBIGNORE": true, "PROMPT_COMMAND": true,
	"SHELLOPTS": true, "BASHOPTS": true, "PS1": true,
	"PS2": true, "PS4": true, "TMPDIR": true,
	// Language runtimes.
	"PYTHONPATH": true, "PYTHONHOME": true,
	"PYTHONSTARTUP": true, "NODE_OPTIONS": true,
	"RUBYOPT": true, "RUBYLIB": true, "PERL5OPT": true,
	"PERLLIB": true, "JAVA_TOOL_OPTIONS": true,
	"_JAVA_OPTIONS": true, "JDK_JAVA_OPTIONS": true,
	"DOTNET_STARTUP_HOOKS": true, "CLASSPATH": true,
	// Go toolchain (the workflow's test step runs go test).
	"GOFLAGS": true, "GOPATH": true, "GOROOT": true,
	"GOCACHE": true, "GOMODCACHE": true, "GOPROXY": true,
	"GOSUMDB": true, "GONOSUMDB": true, "GONOSUMCHECK": true,
	"GOPRIVATE": true, "GOTOOLCHAIN": true,
	"GOENV": true, "CC": true, "CXX": true,
	"CGO_ENABLED": true, "CGO_CFLAGS": true,
	"CGO_CPPFLAGS": true, "CGO_CXXFLAGS": true,
	"CGO_LDFLAGS": true, "CGO_FFLAGS": true,
	// Network / credential plumbing a test step inherits.
	"SSH_AUTH_SOCK": true, "DOCKER_HOST": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
	"NO_PROXY": true, "SSL_CERT_FILE": true,
	"SSL_CERT_DIR": true, "REQUESTS_CA_BUNDLE": true,
	"CURL_HOME": true, "WGETRC": true, "NETRC": true,
}

// dangerousEnvPrefixes cover families no suite value may
// squat on: dynamic loader, CI platform, git (go test can
// invoke it for module fetches), and bash function imports.
var dangerousEnvPrefixes = []string{
	"LD_", "DYLD_", "GITHUB_", "ACTIONS_", "RUNNER_",
	"GIT_", "BASH_FUNC_", "COMPLUS_",
}

func dangerousEnvName(name string) bool {
	if name == "" {
		return false
	}
	if dangerousEnvNames[name] {
		return true
	}
	for _, prefix := range dangerousEnvPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// checkEnvCollisions refuses env names that alias two
// different suite values to one variable.
func checkEnvCollisions(cases []Case, baseEnv string) error {
	tokenEnvs := map[string]bool{}
	for _, c := range cases {
		tokenEnvs[c.OwnerTokenEnv] = true
		tokenEnvs[c.AttackerTokenEnv] = true
	}
	if tokenEnvs[baseEnv] {
		return fmt.Errorf("negtest: base URL env var %q is also an identity token env var", baseEnv)
	}
	for _, c := range cases {
		if c.CanaryEnv == baseEnv {
			return fmt.Errorf("negtest: case %s canary env var %q is also the base URL env var", c.ID, c.CanaryEnv)
		}
		if tokenEnvs[c.CanaryEnv] {
			return fmt.Errorf("negtest: case %s canary env var %q is also an identity token env var", c.ID, c.CanaryEnv)
		}
	}
	return nil
}
