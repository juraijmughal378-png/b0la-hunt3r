package negtest

import (
	"fmt"
	"regexp"
	"strings"
)

// GitHub Actions workflow generation (2026-12-22).
//
// Generate renders the regression suite; this file renders the
// CI workflow that runs the generated Go suite on every pull
// request and push, so the negative authorization checks are
// enforced by the platform rather than by someone remembering
// to run them. The security posture is the point:
//
//   - The trigger is plain pull_request, never the privileged
//     variant that runs fork code with repository secrets in
//     scope. A fork pull request therefore gets no secrets and
//     the generated suite fails loudly (missing env vars fail,
//     never skip) instead of passing vacuously — annoying for
//     fork contributors, but the alternative hands bearer
//     tokens to untrusted code, which is exactly the class of
//     hole this package exists to keep closed.
//   - Top-level permissions are contents: read and checkout
//     does not persist credentials, so the job token can do
//     nothing but read the code it is testing.
//   - Secrets are referenced only as ${{ secrets.NAME }}
//     expressions, only in the env block of the single test
//     step (not the checkout or setup steps), and NAME is
//     always an environment variable name derived from the
//     validated findings — identity token env vars, canary
//     env vars and the base-URL env var. No secret value, and
//     no operator-supplied string, is ever spliced into the
//     YAML: every interpolated value is either a constant, a
//     validated env name, a validated Go version, a validated
//     relative package directory, or an integer in range.
//   - Actions are pinned to major-version tags
//     (actions/checkout@v4, actions/setup-go@v5), the runner
//     image is pinned, and the job has an explicit
//     timeout-minutes so a hung target cannot burn CI minutes
//     or stall a merge queue indefinitely.
//   - The test command uses -count=1 so a cached "pass" from
//     an earlier run can never stand in for a fresh check
//     against the target.
//
// Generation is pure and deterministic, like Generate: the
// same findings in any order produce a byte-identical
// workflow, so it diffs cleanly in review.

// WorkflowFilename is where GenerateWorkflow's output is meant
// to be written in the target repository.
const WorkflowFilename = ".github/workflows/bola-negative.yml"

// Defaults applied when the corresponding WorkflowOptions
// field is zero.
const (
	DefaultGoVersion      = "1.23"
	DefaultTimeoutMinutes = 10
	DefaultPackageDir     = "."

	maxTimeoutMinutes = 60
)

// goVersionRE accepts only a plain numeric Go version such as
// "1.23" or "1.23.4". Anything else — "stable", a range, or a
// YAML injection attempt — is rejected, because the value is
// spliced into generated YAML.
var goVersionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+(\.[0-9]+)?$`)

// packageDirSegmentRE is one path segment of a relative Go
// package directory: no dots-only segments, no shell or YAML
// metacharacters, so the value is inert both as a YAML scalar
// and inside the `go test` command line.
var packageDirSegmentRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// WorkflowOptions tunes GenerateWorkflow. The zero value is
// valid and yields the defaults documented per field.
type WorkflowOptions struct {
	// Suite is passed through to Generate, so package name,
	// base-URL env var and unauthenticated statuses are
	// validated exactly as for the suite itself. Only the
	// resulting env-var contract affects the workflow.
	Suite Options
	// GoVersion is the toolchain actions/setup-go installs,
	// as a plain numeric version ("1.23", "1.23.4").
	// Default DefaultGoVersion.
	GoVersion string
	// TimeoutMinutes bounds the whole job. Default
	// DefaultTimeoutMinutes; must be 1..60 when set.
	TimeoutMinutes int
	// PackageDir is the repository-relative directory holding
	// the generated GoTestFilename file, e.g. "negtest" or
	// "internal/negtestgen". Default "." (repository root).
	// It must be a clean relative path: no leading slash, no
	// "." or ".." segments, no metacharacters.
	PackageDir string
}

// GenerateWorkflow validates findings exactly as Generate does
// (identity names, env-var names and every other descriptor
// field go through the existing validation) and renders a
// deterministic GitHub Actions workflow that runs the
// generated Go negative authorization suite in CI.
//
// The workflow reads every value the suite needs — base URL,
// per-identity bearer tokens, canary markers — from repository
// secrets named identically to the env vars the suite expects,
// referenced only as ${{ secrets.NAME }} in the test step's
// env block. Configuring those secrets (against a staging/lab
// target with dedicated test accounts) is the operator's one
// manual step; their names are listed in the workflow header.
func GenerateWorkflow(findings []Finding, opts WorkflowOptions) (string, error) {
	// Reuse Generate wholesale: identity/env-name validation,
	// duplicate and collision checks, deterministic ordering
	// and the env-requirement contract all stay in one place,
	// so the workflow can never drift from the suite it runs.
	suite, err := Generate(findings, opts.Suite)
	if err != nil {
		return "", err
	}
	// Workflow-only fields get the same secret-shape
	// refusal as descriptor fields, before the validators
	// below quote them (wave3A 2026-12-22).
	for _, field := range []struct{ name, value string }{
		{"go version", opts.GoVersion},
		{"package dir", opts.PackageDir},
	} {
		if kind := descriptorSecretKind(field.value); kind != "" {
			return "", fmt.Errorf("negtest: %s contains a secret-shaped string (%s) [value withheld]", field.name, kind)
		}
	}

	goVersion := strings.TrimSpace(opts.GoVersion)
	if goVersion == "" {
		goVersion = DefaultGoVersion
	}
	if !goVersionRE.MatchString(goVersion) {
		return "", fmt.Errorf("negtest: go version %q must be a plain numeric version such as %q", opts.GoVersion, DefaultGoVersion)
	}

	timeout := opts.TimeoutMinutes
	if timeout == 0 {
		timeout = DefaultTimeoutMinutes
	}
	if timeout < 1 || timeout > maxTimeoutMinutes {
		return "", fmt.Errorf("negtest: timeout %d minutes is outside 1..%d", opts.TimeoutMinutes, maxTimeoutMinutes)
	}

	pkgDir := strings.TrimSpace(opts.PackageDir)
	if pkgDir == "" {
		pkgDir = DefaultPackageDir
	}
	if err := validatePackageDir(pkgDir); err != nil {
		return "", err
	}
	testTarget := pkgDir
	if pkgDir != "." {
		testTarget = "./" + pkgDir
	}

	reqs := suite.envRequirements()
	// Defence in depth: Generate already guarantees these
	// names, but they are about to be spliced into YAML and
	// into ${{ secrets.* }} expressions, so re-check each one
	// against the env-name allowlist before rendering. An
	// identity or env name that somehow carried a newline, a
	// brace or a quote stops here, never in the workflow.
	for _, e := range reqs {
		if !envNameRE.MatchString(e.Name) {
			return "", fmt.Errorf("negtest: env var name %q is not a valid environment variable name", e.Name)
		}
		// Wave12A: re-check the execution-steering guard
		// too, not just the syntax. These names become
		// step env keys populated from secrets; a name
		// like BASH_ENV or GOFLAGS must stop here even
		// if Generate's check ever regresses.
		if dangerousEnvName(e.Name) {
			return "", fmt.Errorf("negtest: env var name %q is a reserved execution-affecting name; choose a suite-specific name", e.Name)
		}
	}

	var b strings.Builder
	b.WriteString("# Code generated by b0la-hunt3r negtest. DO NOT EDIT.\n")
	b.WriteString("#\n")
	b.WriteString("# Runs the generated negative authorization regression suite\n")
	b.WriteString("# (" + GoTestFilename + ") so a previously confirmed BOLA /\n")
	b.WriteString("# broken-access-control finding cannot silently regress.\n")
	b.WriteString("#\n")
	writeHonestyComment(&b, "# ")
	b.WriteString("# Configure these repository secrets before enabling, pointing\n")
	b.WriteString("# at a staging/lab target seeded with the owner objects and\n")
	b.WriteString("# canary markers from the manifest, using dedicated test\n")
	b.WriteString("# accounts only:\n")
	for _, e := range reqs {
		fmt.Fprintf(&b, "#   %s\n", e.Name)
	}
	b.WriteString("#\n")
	b.WriteString("# Secrets are unavailable to pull requests from forks, so such\n")
	b.WriteString("# runs fail loudly on the missing env vars instead of passing\n")
	b.WriteString("# vacuously. Do not \"fix\" that by switching to a privileged\n")
	b.WriteString("# pull-request trigger: it would run untrusted fork code with\n")
	b.WriteString("# these bearer tokens in scope.\n")
	b.WriteString("name: BOLA negative authorization\n")
	b.WriteString("\n")
	// "on" is quoted: unquoted, YAML 1.1 parsers read it as the
	// boolean true, which breaks generic YAML tooling even
	// though GitHub itself accepts either form.
	b.WriteString("\"on\":\n")
	b.WriteString("  pull_request:\n")
	b.WriteString("  push:\n")
	b.WriteString("    branches: [main]\n")
	b.WriteString("  workflow_dispatch:\n")
	b.WriteString("\n")
	b.WriteString("permissions:\n")
	b.WriteString("  contents: read\n")
	b.WriteString("\n")
	b.WriteString("jobs:\n")
	b.WriteString("  negtest:\n")
	b.WriteString("    name: Negative authorization regression\n")
	b.WriteString("    runs-on: ubuntu-24.04\n")
	fmt.Fprintf(&b, "    timeout-minutes: %d\n", timeout)
	b.WriteString("    steps:\n")
	b.WriteString("      - name: Check out repository\n")
	b.WriteString("        uses: actions/checkout@v4\n")
	b.WriteString("        with:\n")
	b.WriteString("          persist-credentials: false\n")
	b.WriteString("      - name: Set up Go\n")
	b.WriteString("        uses: actions/setup-go@v5\n")
	b.WriteString("        with:\n")
	// Quoted so "1.20" is not read as the float 1.2.
	fmt.Fprintf(&b, "          go-version: %q\n", goVersion)
	// The generated suite is stdlib-only and the target repo
	// may have no go.sum; caching would only add a failure
	// mode here.
	b.WriteString("          cache: false\n")
	b.WriteString("      - name: Run negative authorization suite\n")
	// Secrets exist only in this step's environment: checkout
	// and setup run without them, so a compromised action
	// cannot read bearer tokens it never needed.
	b.WriteString("        env:\n")
	for _, e := range reqs {
		fmt.Fprintf(&b, "          %s: ${{ secrets.%s }}\n", e.Name, e.Name)
	}
	// -count=1: never let a cached pass stand in for a fresh
	// check against the target.
	fmt.Fprintf(&b, "        run: go test -run '^TestNegativeAuthorization$' -count=1 -v %s\n", testTarget)
	return b.String(), nil
}

// validatePackageDir accepts "." or a clean relative path of
// inert segments. The value lands inside a shell command line
// in generated YAML, so anything that could break out of a
// single argv word — whitespace, quotes, $, ;, backticks,
// glob or brace characters, ".." traversal — is rejected.
func validatePackageDir(dir string) error {
	if dir == "." {
		return nil
	}
	if len(dir) > 256 {
		return fmt.Errorf("negtest: package dir is %d bytes, over the 256-byte limit", len(dir))
	}
	for _, seg := range strings.Split(dir, "/") {
		if !packageDirSegmentRE.MatchString(seg) {
			return fmt.Errorf("negtest: package dir %q must be a clean relative path of [A-Za-z0-9._-] segments (no leading slash, no . or .. segments, no metacharacters)", dir)
		}
	}
	return nil
}
