package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/negtest"
)

// cmdNegtest turns confirmed findings (JSON array, or an
// object with a "findings" array) into the negative
// authorization regression suite from internal/negtest:
// a Go test file, a POSIX sh/curl script and a JSON
// manifest, written to --out-dir. With --workflow it also
// writes the GitHub Actions workflow (bola-negative.yml,
// negtest.GenerateWorkflow) into --out-dir, for the
// operator to place under .github/workflows/ in the target
// repository. Generation is pure and
// offline; tokens and canary values are read by the
// generated suite from the environment at run time and
// never enter this command's input or output.
//
// Input discipline: findings files describe real
// endpoints and identities, so no error path echoes file
// contents, flag values or paths back to stderr/logs —
// errors are generic, and the --json summary carries
// only the case count and the artefact file names.
// Existing artefacts are never overwritten unless
// --force is given.
const negtestUsage = "usage: b0la-hunt3r negtest --out-dir <dir> [--workflow] [--force] [--json] <findings.json>"

// negtestMaxInputBytes caps the findings file. The
// generator already limits case count and body size;
// this bounds the raw read so a stray huge file cannot
// exhaust memory before validation runs.
const negtestMaxInputBytes = 4 << 20

// negtestFinding is the on-disk JSON shape of one
// negtest.Finding, snake_case to match the generated
// manifest's field names.
type negtestFinding struct {
	ID                      string `json:"id"`
	Method                  string `json:"method"`
	URLTemplate             string `json:"url_template"`
	ObjectID                string `json:"object_id"`
	Owner                   string `json:"owner"`
	Attacker                string `json:"attacker"`
	CanaryEnv               string `json:"canary_env"`
	EnforcedStatuses        []int  `json:"enforced_statuses"`
	UnauthenticatedStatuses []int  `json:"unauthenticated_statuses"`
	OwnerStatuses           []int  `json:"owner_statuses"`
	RequestBody             string `json:"request_body"`
	ContentType             string `json:"content_type"`
	Verdict                 string `json:"verdict"`
	Rule                    string `json:"rule"`
}

func (f negtestFinding) finding() negtest.Finding {
	return negtest.Finding{
		ID:                      f.ID,
		Method:                  f.Method,
		URLTemplate:             f.URLTemplate,
		ObjectID:                f.ObjectID,
		Owner:                   f.Owner,
		Attacker:                f.Attacker,
		CanaryEnv:               f.CanaryEnv,
		EnforcedStatuses:        f.EnforcedStatuses,
		UnauthenticatedStatuses: f.UnauthenticatedStatuses,
		OwnerStatuses:           f.OwnerStatuses,
		RequestBody:             f.RequestBody,
		ContentType:             f.ContentType,
		Verdict:                 f.Verdict,
		Rule:                    f.Rule,
	}
}

// negtestSummary is the --json shape: counts and file
// names only, never artefact contents.
type negtestSummary struct {
	CaseCount int      `json:"case_count"`
	Files     []string `json:"files"`
}

func cmdNegtest(argv []string, stdout, stderr io.Writer) (code int) {
	cw := &checkedWriter{w: stdout}
	stdout = cw
	defer func() { code = checkedExit(cw, stderr, code) }()
	outDir := ""
	force, asJSON, workflow := false, false, false
	var files []string
	seenFlag := map[string]bool{}
	for i := 0; i < len(argv); i++ {
		a := argv[i]
		if !strings.HasPrefix(a, "--") {
			files = append(files, a)
			continue
		}
		// --out-dir accepts --out-dir=<dir> (house
		// rule, wave 12; glued form lane I
		// 2026-12-31). A glued bool value is a
		// usage error.
		name, gluedValue, glued := strings.Cut(a, "=")
		if seenFlag[name] {
			fmt.Fprintln(stderr, negtestUsage)
			return 2
		}
		seenFlag[name] = true
		switch name {
		case "--out-dir":
			if glued {
				outDir = gluedValue
			} else {
				if i+1 >= len(argv) ||
					strings.HasPrefix(argv[i+1], "--") {
					fmt.Fprintln(stderr, negtestUsage)
					return 2
				}
				outDir = argv[i+1]
				i++
			}
			if outDir == "" {
				fmt.Fprintln(stderr, negtestUsage)
				return 2
			}
		case "--workflow":
			if glued {
				fmt.Fprintln(stderr, negtestUsage)
				return 2
			}
			workflow = true
		case "--force":
			if glued {
				fmt.Fprintln(stderr, negtestUsage)
				return 2
			}
			force = true
		case "--json":
			if glued {
				fmt.Fprintln(stderr, negtestUsage)
				return 2
			}
			asJSON = true
		default:
			// Never echo the argument: an unknown
			// --flag=value would write the value to
			// stderr/logs.
			fmt.Fprintln(stderr, negtestUsage)
			return 2
		}
	}
	if outDir == "" || len(files) != 1 {
		fmt.Fprintln(stderr, negtestUsage)
		return 2
	}

	findings, err := readNegtestFindings(files[0])
	if err != nil {
		fmt.Fprintln(stderr, "ERROR: cannot read findings file as JSON findings (contents withheld)")
		return 2
	}
	suite, err := negtest.Generate(findings, negtest.Options{})
	if err != nil {
		// Generate's errors name offending field
		// values; withhold them for the same reason
		// unknown flags are withheld.
		fmt.Fprintln(stderr, "ERROR: invalid findings (details withheld)")
		return 2
	}

	artefacts := []struct {
		name    string
		content string
	}{
		{negtest.GoTestFilename, suite.GoTest},
		{negtest.ShellFilename, suite.ShellScript},
		{negtest.ManifestFilename, suite.Manifest},
	}
	if workflow {
		wf, err := negtest.GenerateWorkflow(findings, negtest.WorkflowOptions{})
		if err != nil {
			// Same withholding as Generate above:
			// the error may name finding values.
			fmt.Fprintln(stderr, "ERROR: invalid findings (details withheld)")
			return 2
		}
		// WorkflowFilename is the target-repo path
		// (.github/workflows/bola-negative.yml); this
		// command writes only its base name into
		// --out-dir, alongside the rest of the suite,
		// so the same 0600 / overwrite / --force /
		// rollback discipline below covers it.
		artefacts = append(artefacts, struct {
			name    string
			content string
		}{filepath.Base(negtest.WorkflowFilename), wf})
	}

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		fmt.Fprintln(stderr, "ERROR: cannot create output directory")
		return 2
	}
	if info, err := os.Stat(outDir); err != nil || !info.IsDir() {
		fmt.Fprintln(stderr, "ERROR: output path is not a directory")
		return 2
	}

	// Refuse the whole write before touching anything
	// if any artefact already exists, so a refusal never
	// leaves a half-updated suite behind.
	if !force {
		for _, art := range artefacts {
			if _, err := os.Lstat(filepath.Join(outDir, art.name)); err == nil {
				fmt.Fprintf(stderr, "ERROR: %s already exists (use --force to overwrite)\n", art.name)
				return 2
			} else if !os.IsNotExist(err) {
				fmt.Fprintln(stderr, "ERROR: cannot inspect output directory")
				return 2
			}
		}
	}

	// Record which artefacts already exist so rollback
	// only removes files this run newly created. Before
	// the 2026-12-22 review, a failed --force run deleted
	// pre-existing artefacts it had already replaced:
	// replacing a file and then removing it on a later
	// failure destroys the operator's previous suite
	// instead of merely leaving it updated.
	preExisting := map[string]bool{}
	for _, art := range artefacts {
		if _, err := os.Lstat(filepath.Join(outDir, art.name)); err == nil {
			preExisting[art.name] = true
		}
	}
	var created []string
	for _, art := range artefacts {
		if err := writeNegtestArtefact(outDir, art.name, art.content, force); err != nil {
			// Roll back files this run created so a
			// failed run leaves no partial suite.
			// Pre-existing files replaced under
			// --force cannot be restored, but they
			// are left in place (whole, via the
			// temp-file rename), never deleted.
			for _, name := range created {
				if !preExisting[name] {
					_ = os.Remove(filepath.Join(outDir, name))
				}
			}
			fmt.Fprintf(stderr, "ERROR: cannot write %s\n", art.name)
			return 2
		}
		created = append(created, art.name)
	}

	names := make([]string, len(artefacts))
	for i, art := range artefacts {
		names[i] = art.name
	}
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(negtestSummary{
			CaseCount: len(suite.Cases),
			Files:     names,
		}); err != nil {
			fmt.Fprintln(stderr, "ERROR: cannot write summary")
			return 2
		}
		return 0
	}
	fmt.Fprintf(stdout, "Negative authorization suite: %d case(s)\n", len(suite.Cases))
	for _, name := range names {
		fmt.Fprintf(stdout, "  %s\n", name)
	}
	return 0
}

// readNegtestFindings reads a findings file holding
// either a JSON array of findings or an object with a
// single "findings" array. Unknown fields and trailing
// data are rejected: a silently ignored misspelled
// field would generate a suite that does not test what
// the operator described.
func readNegtestFindings(path string) ([]negtest.Finding, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, negtestMaxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > negtestMaxInputBytes {
		return nil, fmt.Errorf("findings file too large")
	}
	trimmed := bytes.TrimSpace(raw)
	var decoded []negtestFinding
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	switch {
	case len(trimmed) > 0 && trimmed[0] == '[':
		if err := dec.Decode(&decoded); err != nil {
			return nil, err
		}
	case len(trimmed) > 0 && trimmed[0] == '{':
		var wrapper struct {
			Findings []negtestFinding `json:"findings"`
		}
		if err := dec.Decode(&wrapper); err != nil {
			return nil, err
		}
		decoded = wrapper.Findings
	default:
		return nil, fmt.Errorf("findings file is not a JSON array or object")
	}
	// Reject trailing data with a second decode, not
	// dec.More(): More() reports false for a trailing
	// "]" or "}", so "[...] ]" was silently accepted
	// (review 2026-12-22).
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing data after findings JSON")
	}
	findings := make([]negtest.Finding, len(decoded))
	for i, d := range decoded {
		findings[i] = d.finding()
	}
	return findings, nil
}

// writeNegtestArtefact writes one artefact with 0600
// permissions. Without force it creates the file
// exclusively, so a file appearing after the existence
// check is still never clobbered. With force it writes
// a 0600 temp file in the same directory and renames it
// over the target, so the target is never a truncated
// half-write and never keeps wider pre-existing
// permissions.
func writeNegtestArtefact(dir, name, content string, force bool) error {
	target := filepath.Join(dir, name)
	if !force {
		f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.WriteString(content); err != nil {
			_ = f.Close()
			_ = os.Remove(target)
			return err
		}
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			_ = os.Remove(target)
			return err
		}
		return f.Close()
	}
	tmp, err := os.CreateTemp(dir, ".negtest-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, target)
}
