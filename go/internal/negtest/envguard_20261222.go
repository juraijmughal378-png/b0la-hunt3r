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
	// Wave3A 2026-12-22 additions: workspace/experiment/
	// tmp steering and VCS/insecure fetch policy.
	"GOWORK": true, "GOEXPERIMENT": true, "GOTMPDIR": true,
	"GOVCS": true, "GOINSECURE": true, "PKG_CONFIG": true,
	"PKG_CONFIG_PATH": true, "MAKEFLAGS": true,
	"PERL5LIB": true, "PYTHONBREAKPOINT": true,
	"LESSOPEN": true, "LESSCLOSE": true, "PAGER": true,
	"MANPAGER": true,
	// Network / credential plumbing a test step inherits.
	"SSH_AUTH_SOCK": true, "DOCKER_HOST": true,
	"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true,
	"NO_PROXY": true, "SSL_CERT_FILE": true,
	"SSL_CERT_DIR": true, "REQUESTS_CA_BUNDLE": true,
	"CURL_HOME": true, "WGETRC": true, "NETRC": true,
	// Wave3A: OpenSSL config/modules load code, the TLS
	// key log writes session secrets to a chosen file, and
	// a swapped CA bundle re-roots trust for curl.
	"OPENSSL_CONF": true, "OPENSSL_MODULES": true,
	"OPENSSL_ENGINES": true, "SSLKEYLOGFILE": true,
	"CURL_CA_BUNDLE": true,
	// Wave12A 2026-12-22 final hardening. The enumerated
	// list missed whole steering families a canary/base
	// name could squat on in the workflow step:
	//   - Go runtime/toolchain knobs beyond GOFLAGS
	//     (GOAUTH can name a credential helper command,
	//     GODEBUG flips runtime/TLS behaviour, GOOS/GOARCH
	//     retarget the test binary);
	//   - compiler/linker tool names and flag vars a
	//     cgo build of the generated suite would honour
	//     (LD/AR/NM/... are executed, CFLAGS/LDFLAGS are
	//     spliced into compiler invocations);
	//   - archive/search option vars (TAR_OPTIONS and
	//     friends inject flags into tools CI steps run);
	//   - editor/browser/pager commands other steps may
	//     spawn, and locale/terminfo/timezone file lookup;
	//   - credential-file plumbing for databases and
	//     cloud CLIs (the prefix list covers the families,
	//     these are the unprefixed spellings);
	//   - Windows execution names, for completeness when
	//     the workflow is ported to a Windows runner.
	"GOAUTH": true, "GODEBUG": true, "GOCOVERDIR": true,
	"GOOS": true, "GOARCH": true, "GO111MODULE": true,
	"GCCGO": true, "AR": true, "LD": true, "NM": true,
	"OBJCOPY": true, "OBJDUMP": true, "RANLIB": true,
	"READELF": true, "STRIP": true, "AS": true,
	"CFLAGS": true, "CPPFLAGS": true, "CXXFLAGS": true,
	"LDFLAGS": true, "LDLIBS": true, "FFLAGS": true,
	"MAKEFILES": true, "MFLAGS": true,
	"TAR_OPTIONS": true, "GZIP": true, "ZIPOPT": true,
	"UNZIPOPT": true, "GREP_OPTIONS": true,
	"EDITOR": true, "VISUAL": true, "FCEDIT": true,
	"BROWSER": true, "TERM": true, "TERMINFO": true,
	"TERMINFO_DIRS": true, "TERMCAP": true, "TZ": true,
	"LANG": true, "LANGUAGE": true, "LOCPATH": true,
	"NLSPATH": true, "HOSTALIASES": true,
	"RESOLV_HOST_CONF": true, "INPUTRC": true,
	"HISTFILE": true, "MAIL": true, "MAILPATH": true,
	"PGPASSFILE": true, "PGSERVICEFILE": true,
	"PGSSLROOTCERT": true, "PGHOST": true, "PGUSER": true,
	"PGPASSWORD": true, "MYSQL_PWD": true,
	"MYSQL_HOME": true, "REDISCLI_AUTH": true,
	"KUBECONFIG": true, "CI": true,
	"CONTINUOUS_INTEGRATION": true, "WORKSPACE": true,
	"COMSPEC": true, "PATHEXT": true, "SYSTEMROOT": true,
	"WINDIR": true, "TEMP": true, "TMP": true,
	"APPDATA": true, "LOCALAPPDATA": true,
	"PROGRAMDATA": true, "USERPROFILE": true,
	"HOMEDRIVE": true, "HOMEPATH": true,
}

// dangerousEnvPrefixes cover families no suite value may
// squat on: dynamic loader, CI platform, git (go test can
// invoke it for module fetches), and bash function imports.
var dangerousEnvPrefixes = []string{
	"LD_", "DYLD_", "GITHUB_", "ACTIONS_", "RUNNER_",
	"GIT_", "BASH_FUNC_", "COMPLUS_",
	// Wave3A 2026-12-22: the whole CGO flag family (not
	// just the enumerated spellings), action-input
	// squatting, and npm config (script-shell steering).
	"CGO_", "INPUT_", "NPM_CONFIG_",
	// Wave12A 2026-12-22: reserved namespaces whose
	// members steer execution, credentials or the CI
	// platform itself. Squatting any of them exports a
	// same-named repository secret into the test step
	// under a meaning the platform/toolchain assigns,
	// not the suite's. Suite values belong in
	// suite-specific names (BOLA_NEGTEST_*, ORDER_CANARY,
	// STAGING_URL stay valid; none of these prefixes
	// matches them).
	"CI_", // GitLab CI predefined variables (incl. job token)
	"AWS_", "AZURE_", "GOOGLE_", "GCP_", "GCLOUD_",
	"VAULT_", "CONSUL_", "TF_", "ARM_", // cloud / IaC credentials
	"DOCKER_", "KUBERNETES_", // container / cluster steering
	"SSH_", "GPG", "GNUPG", "XDG_", "SYSTEMD_", // agent, keyring, config lookup
	"NODE_", "PYTHON", "RUBY", "PERL", "JAVA_", "JDK_",
	"DOTNET_", "CARGO_", "RUST", "CMAKE_", "BUNDLE_",
	"GEM_", "MAVEN_", "GRADLE_", // language runtime/toolchain
	"BASH_", "ZSH_", "FISH_", "POWERSHELL_", // shell startup
	"OPENSSL_", "SSL_", "CURL_", "WGET", // TLS / fetch plumbing
	"LC_", "MYSQL_", // locale files, database credentials
	"JENKINS_", "BITBUCKET_", "CIRCLE_", "TRAVIS_",
	"APPVEYOR_", "CODEBUILD_", "TEAMCITY_",
	"BUILDKITE_", "DRONE_", "GITLAB_", "SYSTEM_",
	"AGENT_", "PIPELINE_", // other CI platforms
	"YARN_", "PNPM_", "NPM_", // JS package-manager config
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
