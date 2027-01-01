package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/mutationaudit"
)

// Lane B 2027-01-01: mutation-audit (CLI 206)
// integration tests — flags, duplicates, = forms, gate
// exits, marker/planted-value non-printing, menu [16],
// help catalogue, and client-report --mutation-audit
// (MD+HTML) including forged-report refusal.

const (
	mutationAuditMarker  = "lane-b-mutation-marker-9f3"
	mutationAuditPlanted = "lane-b-planted-value-7d1"
	mutationAuditQuery   = "query-secret-7d1"
)

// mutationAuditCaseJSON builds one recorded case whose
// verdict is the named kind. The marker sits in the
// mutated body (and, for already_accessible, the
// baseline body); the recorded path carries a query
// secret that must never print.
func mutationAuditCaseJSON(kind string) string {
	base := fmt.Sprintf(`{"id":"c-%s","kind":"verb_swap",`+
		`"path":"/api/orders/42?token=%s",`+
		`"owner":"alice","attacker":"bob",`+
		`"baseline_method":"GET","mutated_method":"PUT",`+
		`"private_markers":["%s"]`, kind, mutationAuditQuery, mutationAuditMarker)
	switch kind {
	case "confirmed":
		return `{"cases":[` + base +
			`,"baseline_response":{"status":403,"body":"forbidden"},` +
			`"mutated_response":{"status":200,"body":"{\"note\":\"` + mutationAuditMarker + `\"}"}}]}`
	case "enforced":
		return `{"cases":[` + base +
			`,"baseline_response":{"status":403,"body":"forbidden"},` +
			`"mutated_response":{"status":403,"body":"forbidden"}}]}`
	case "spec_behaviour":
		return `{"cases":[` + strings.Replace(base,
			`"mutated_method":"PUT"`, `"mutated_method":"OPTIONS"`, 1) +
			`,"baseline_response":{"status":403,"body":"forbidden"},` +
			`"mutated_response":{"status":200,"body":"","headers":{"Allow":"GET, PUT"}}}]}`
	case "accepted_no_effect":
		return `{"cases":[` + base +
			`,"baseline_response":{"status":403,"body":"forbidden"},` +
			`"mutated_response":{"status":200,"body":"{\"ok\":true}"}}]}`
	case "already_accessible":
		return `{"cases":[` + base +
			`,"baseline_response":{"status":200,"body":"{\"note\":\"` + mutationAuditMarker + `\"}"},` +
			`"mutated_response":{"status":200,"body":"{\"note\":\"` + mutationAuditMarker + `\"}"}}]}`
	case "inconclusive":
		return `{"cases":[` + base +
			`,"mutated_response":{"status":200,"body":"{\"ok\":true}"}}]}`
	default:
		panic(kind)
	}
}

func writeMutationAuditCases(t *testing.T, kind string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(path, []byte(mutationAuditCaseJSON(kind)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeMutationAuditRaw(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runMutationAudit(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cmdMutationAudit(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestMutationAuditExampleTextAndJSON(t *testing.T) {
	example := "../../../examples/mutation-audit.json"
	code, out, errOut := runMutationAudit(example)
	if code != 0 || errOut != "" {
		t.Fatalf("exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"B0LA-HUNT3R mutation audit (offline)",
		"total 6 confirmed 1 enforced 1 spec_behaviour 2 accepted_no_effect 1 already_accessible 0 inconclusive 1",
		"confirmed verb-swap-confirmed verb_swap /api/orders/42 baseline=403 mutated=200 marker=true state_effect=false",
		"enforced override-delete-enforced method_override /api/orders/42",
		"spec_behaviour options-recon verb_swap /api/orders/42",
		"accepted_no_effect content-type-accepted-no-effect content_type_swap /api/orders/42",
		"inconclusive duplicate-field-inconclusive duplicate_field /api/orders/42 baseline=0",
		"spec_behaviour head-spec verb_swap /api/orders/42",
		"gate: PASS",
		"Offline mutation audit only: no traffic was sent.",
		"enforced/spec_behaviour describe these records, not proof the endpoint is safe.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CANARY-OWNER-7f3a9c1e") {
		t.Errorf("private marker leaked into text output:\n%s", out)
	}

	code, out, errOut = runMutationAudit("--json", example)
	if code != 0 || errOut != "" {
		t.Fatalf("json exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "\033[") {
		t.Errorf("JSON output carries ANSI colour:\n%q", out)
	}
	if strings.Contains(out, "CANARY-OWNER-7f3a9c1e") {
		t.Errorf("private marker leaked into JSON output:\n%s", out)
	}
	var rep struct {
		SchemaVersion    int `json:"schema_version"`
		Total            int `json:"total_cases"`
		Confirmed        int `json:"confirmed"`
		Enforced         int `json:"enforced"`
		SpecBehaviour    int `json:"spec_behaviour"`
		AcceptedNoEffect int `json:"accepted_no_effect"`
		Already          int `json:"already_accessible"`
		Inconclusive     int `json:"inconclusive"`
		Rows             []struct {
			Index   int    `json:"index"`
			ID      string `json:"id"`
			Verdict string `json:"verdict"`
			Reason  string `json:"reason"`
		} `json:"rows"`
		Gate struct {
			Tripped bool     `json:"tripped"`
			Reasons []string `json:"reasons"`
		} `json:"gate"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("JSON output does not parse: %v\n%s", err, out)
	}
	if rep.SchemaVersion != 1 || rep.Total != 6 || rep.Confirmed != 1 ||
		rep.Enforced != 1 || rep.SpecBehaviour != 2 || rep.AcceptedNoEffect != 1 ||
		rep.Already != 0 || rep.Inconclusive != 1 || len(rep.Rows) != 6 ||
		rep.Gate.Tripped || len(rep.Gate.Reasons) != 0 {
		t.Errorf("JSON counts/gate wrong: %+v", rep)
	}
	for i, row := range rep.Rows {
		if row.Index != i || row.ID == "" || row.Verdict == "" || row.Reason == "" {
			t.Errorf("row %d malformed: %+v", i, row)
		}
	}
	// The JSON the CLI emits must be exactly what
	// client-report accepts (strict ParseReport recount).
	if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
		t.Errorf("CLI JSON refused by client-report conversion: %v", err)
	}
	if strings.Contains(out, "null") {
		t.Errorf("JSON carries null:\n%s", out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Errorf("JSON output lacks trailing newline")
	}
}

func TestMutationAuditVerdictsAndNoMarkerLeak(t *testing.T) {
	for _, kind := range []string{
		"confirmed", "enforced", "spec_behaviour",
		"accepted_no_effect", "already_accessible", "inconclusive",
	} {
		path := writeMutationAuditCases(t, kind)
		for _, args := range [][]string{{path}, {"--json", path}} {
			code, out, errOut := runMutationAudit(args...)
			if code != 0 {
				t.Errorf("%s %v: exit=%d stderr=%q", kind, args, code, errOut)
			}
			// Marker is in the bodies and the declared
			// markers; the path query carries a secret.
			// None may surface in either format.
			for _, secret := range []string{mutationAuditMarker, mutationAuditQuery} {
				if strings.Contains(out+errOut, secret) {
					t.Errorf("%s %v: %q leaked:\n%s%s", kind, args, secret, out, errOut)
				}
			}
		}
		code, out, _ := runMutationAudit(path)
		if code != 0 || !strings.Contains(out, kind+" c-"+kind+" verb_swap /api/orders/42 ") {
			t.Errorf("%s: verdict line wrong (exit=%d):\n%s", kind, code, out)
		}
		// Each single-verdict report converts for
		// client-report.
		_, jsonOut, _ := runMutationAudit("--json", path)
		if _, err := mutationAuditSummaryFromJSON([]byte(jsonOut)); err != nil {
			t.Errorf("%s: conversion refused genuine report: %v", kind, err)
		}
	}
}

func TestMutationAuditGatesExitCodes(t *testing.T) {
	confirmed := writeMutationAuditCases(t, "confirmed")
	inconclusive := writeMutationAuditCases(t, "inconclusive")
	enforced := writeMutationAuditCases(t, "enforced")
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"confirmed no gate", []string{confirmed}, 0},
		{"fail-on-confirmed trips", []string{"--fail-on-confirmed", confirmed}, 1},
		{"fail-on-confirmed clean", []string{"--fail-on-confirmed", enforced}, 0},
		{"fail-on-confirmed ignores inconclusive", []string{"--fail-on-confirmed", inconclusive}, 0},
		{"fail-on-inconclusive trips", []string{"--fail-on-inconclusive", inconclusive}, 1},
		{"fail-on-inconclusive ignores confirmed", []string{"--fail-on-inconclusive", confirmed}, 0},
		{"max-confirmed 0 trips", []string{"--max-confirmed", "0", confirmed}, 1},
		{"max-confirmed=0 trips", []string{"--max-confirmed=0", confirmed}, 1},
		{"max-confirmed 1 at bound passes", []string{"--max-confirmed", "1", confirmed}, 0},
		{"max-confirmed=1 at bound passes", []string{"--max-confirmed=1", confirmed}, 0},
		{"max-confirmed large passes", []string{"--max-confirmed=10000", confirmed}, 0},
		{"max-confirmed 0 clean passes", []string{"--max-confirmed=0", enforced}, 0},
		{"all gates clean", []string{"--fail-on-confirmed", "--fail-on-inconclusive",
			"--max-confirmed", "0", enforced}, 0},
		{"flags after positional", []string{confirmed, "--fail-on-confirmed"}, 1},
		{"positional between flags", []string{"--json", confirmed, "--fail-on-confirmed"}, 1},
		{"json gate trips", []string{"--json", "--fail-on-inconclusive", inconclusive}, 1},
	}
	for _, tc := range cases {
		code, out, errOut := runMutationAudit(tc.args...)
		if code != tc.want {
			t.Errorf("%s: exit=%d want %d stderr=%q", tc.name, code, tc.want, errOut)
		}
		if out == "" {
			t.Errorf("%s: gate outcome must still print the report", tc.name)
		}
		if strings.Contains(out+errOut, mutationAuditMarker) ||
			strings.Contains(out+errOut, mutationAuditQuery) {
			t.Errorf("%s: marker/query secret leaked", tc.name)
		}
	}

	// Combined gates on the bundled sample: every reason,
	// in producer order, in JSON; exit 1; gate line in text.
	example := "../../../examples/mutation-audit.json"
	gates := []string{"--fail-on-confirmed", "--fail-on-inconclusive",
		"--max-confirmed=0"}
	code, out, _ := runMutationAudit(append([]string{"--json"}, append(gates, example)...)...)
	if code != 1 {
		t.Fatalf("combined gates exit=%d", code)
	}
	var rep struct {
		Gate struct {
			Tripped bool     `json:"tripped"`
			Reasons []string `json:"reasons"`
		} `json:"gate"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	wantReasons := []string{
		"confirmed present",
		"inconclusive present",
		"confirmed 1 exceeds max 0",
	}
	if !rep.Gate.Tripped || strings.Join(rep.Gate.Reasons, "|") != strings.Join(wantReasons, "|") {
		t.Errorf("gate reasons = %v, want %v", rep.Gate.Reasons, wantReasons)
	}
	if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
		t.Errorf("gated CLI JSON refused by conversion: %v", err)
	}
	code, out, _ = runMutationAudit(append(gates, example)...)
	if code != 1 || !strings.Contains(out, "gate: TRIPPED (confirmed present; inconclusive present; confirmed 1 exceeds max 0)") {
		t.Errorf("text gate line wrong exit=%d:\n%s", code, out)
	}
}

func TestMutationAuditFlagParsingRefusals(t *testing.T) {
	path := writeMutationAuditCases(t, "enforced")
	bad := map[string][]string{
		"no args":                 {},
		"only flags":              {"--json"},
		"two positionals":         {path, path},
		"unknown flag":            {"--nope", path},
		"unknown glued":           {"--nope=" + mutationAuditMarker, path},
		"single dash":             {"-", path},
		"double dash terminator":  {"--", path},
		"bool glued true":         {"--json=true", path},
		"bool glued empty":        {"--fail-on-confirmed=", path},
		"bool glued inconclusive": {"--fail-on-inconclusive=false", path},
		"dup json":                {"--json", "--json", path},
		"dup fail-on-confirmed":   {"--fail-on-confirmed", "--fail-on-confirmed", path},
		"dup fail-on-inconclusive": {"--fail-on-inconclusive",
			"--fail-on-inconclusive", path},
		"dup max spaced":        {"--max-confirmed", "1", "--max-confirmed", "2", path},
		"dup max glued":         {"--max-confirmed=1", "--max-confirmed=2", path},
		"dup max mixed":         {"--max-confirmed", "1", "--max-confirmed=2", path},
		"dup max mixed reverse": {"--max-confirmed=1", "--max-confirmed", "2", path},
		"max missing value":     {path, "--max-confirmed"},
		"max glued empty":       {"--max-confirmed=", path},
		"max negative":          {"--max-confirmed", "-1", path},
		"max glued negative":    {"--max-confirmed=-1", path},
		"max float":             {"--max-confirmed=1.5", path},
		"max hex":               {"--max-confirmed=0x1", path},
		"max word":              {"--max-confirmed", "one", path},
		"max overflow":          {"--max-confirmed=99999999999999999999999", path},
		"max swallows flag":     {"--max-confirmed", "--json", path},
		"max glued flag":        {"--max-confirmed=--json", path},
		"empty positional":      {""},
		"help flag":             {"--help", path},
		"short flag":            {"-j", path},
	}
	for name, args := range bad {
		code, out, errOut := runMutationAudit(args...)
		if code != 2 {
			t.Errorf("%s: exit=%d want 2 (out=%q err=%q)", name, code, out, errOut)
		}
		if out != "" {
			t.Errorf("%s: refusal printed a report:\n%s", name, out)
		}
		if !strings.Contains(errOut, "usage: b0la-hunt3r mutation-audit") &&
			!strings.Contains(errOut, "ERROR:") {
			t.Errorf("%s: stderr lacks usage/error: %q", name, errOut)
		}
		if strings.Contains(out+errOut, mutationAuditMarker) {
			t.Errorf("%s: marker echoed in refusal", name)
		}
		if strings.Contains(errOut, "\033[") {
			t.Errorf("%s: refusal carries ANSI colour: %q", name, errOut)
		}
	}
}

func TestMutationAuditMissingAndInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, mutationAuditMarker+"-missing.json")
	code, out, errOut := runMutationAudit(missing)
	if code != 2 || out != "" {
		t.Fatalf("missing file exit=%d out=%q", code, out)
	}
	if strings.Contains(errOut, mutationAuditMarker) || strings.Contains(errOut, missing) {
		t.Errorf("missing-file error echoes the path/marker: %q", errOut)
	}
	if !strings.Contains(errOut, "cannot read cases") {
		t.Errorf("missing-file error unhelpful: %q", errOut)
	}

	// A directory is not a cases file.
	if code, out, _ := runMutationAudit(dir); code != 2 || out != "" {
		t.Errorf("directory exit=%d out=%q, want 2/empty", code, out)
	}

	invalid := map[string]string{
		"empty":          "",
		"not json":       mutationAuditMarker,
		"empty cases":    `{"cases":[]}`,
		"duplicate keys": `{"cases":[],"cases":[]}`,
		"unknown field":  `{"cases":[],"bogus":"` + mutationAuditMarker + `"}`,
		"case variant":   `{"Cases":[]}`,
		"trailing data":  mutationAuditCaseJSON("enforced") + ` {"x":1}`,
		"null cases":     `{"cases":null}`,
		"owner equals attacker": strings.Replace(mutationAuditCaseJSON("enforced"),
			`"attacker":"bob"`, `"attacker":"alice"`, 1),
		"bad kind": strings.Replace(mutationAuditCaseJSON("enforced"),
			`"kind":"verb_swap"`, `"kind":"teleport"`, 1),
		"relative path": strings.Replace(mutationAuditCaseJSON("enforced"),
			`"path":"/api/orders/42?token=`+mutationAuditQuery+`"`,
			`"path":"api/orders/42"`, 1),
		"short marker": strings.Replace(mutationAuditCaseJSON("enforced"),
			mutationAuditMarker, "short", 1),
		"status out of range": strings.Replace(mutationAuditCaseJSON("enforced"),
			`"mutated_response":{"status":403`, `"mutated_response":{"status":99`, 1),
	}
	// Duplicate case id across two cases.
	one := strings.TrimSuffix(strings.TrimPrefix(
		mutationAuditCaseJSON("enforced"), `{"cases":[`), `]}`)
	invalid["duplicate case id"] = `{"cases":[` + one + "," + one + `]}`
	for name, content := range invalid {
		path := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runMutationAudit("--json", path)
		if code != 2 || out != "" {
			t.Errorf("%s: exit=%d out=%q, want 2/empty", name, code, out)
		}
		if strings.Contains(errOut, mutationAuditMarker) ||
			strings.Contains(errOut, mutationAuditQuery) {
			t.Errorf("%s: error echoes marker/secret: %q", name, errOut)
		}
	}
}

func TestMutationAuditColourOutput(t *testing.T) {
	example := "../../../examples/mutation-audit.json"
	_, out, _ := runMutationAudit(example)
	for _, want := range []string{
		"\033[36m\033[1mB0LA-HUNT3R mutation audit (offline)\033[0m",
		"\033[31m\033[1mconfirmed ",
		"\033[33m\033[1minconclusive ",
		"\033[33m\033[1maccepted_no_effect ",
		"\033[32m\033[1menforced ",
		"\033[32m\033[1mspec_behaviour ",
		"\033[32m\033[1mgate: PASS\033[0m",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("colour output missing %q:\n%q", want, out)
		}
	}
	// already_accessible is yellow, never green: the
	// baseline access itself needs triage.
	_, out, _ = runMutationAudit(writeMutationAuditCases(t, "already_accessible"))
	if !strings.Contains(out, "\033[33m\033[1malready_accessible ") {
		t.Errorf("already_accessible not yellow/bold:\n%q", out)
	}
	_, out, _ = runMutationAudit("--fail-on-confirmed", example)
	if !strings.Contains(out, "\033[31m\033[1mgate: TRIPPED") {
		t.Errorf("tripped gate not red/bold:\n%q", out)
	}
	// No colour bleeds into the honesty notice.
	notice := out[strings.Index(out, "Offline mutation audit"):]
	if strings.Contains(notice, "\033[") {
		t.Errorf("notice carries colour:\n%q", notice)
	}
	// Every coloured line resets.
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "\033[") && !strings.HasSuffix(line, "\033[0m") {
			t.Errorf("coloured line without reset: %q", line)
		}
	}
}

func TestMutationAuditDispatchAndHelpCatalogue(t *testing.T) {
	path := writeMutationAuditCases(t, "confirmed")
	if code, out, _ := runCLI("mutation-audit", "--fail-on-confirmed", path); code != 1 ||
		!strings.Contains(out, "gate: TRIPPED") {
		t.Errorf("dispatch gated exit=%d:\n%s", code, out)
	}
	if code, _, errOut := runCLI("mutation-audit", "--bogus", path); code != 2 ||
		!strings.Contains(errOut, "usage: b0la-hunt3r mutation-audit") {
		t.Errorf("dispatch usage exit=%d stderr=%q", code, errOut)
	}
	// Help catalogue: the printed usage names the command
	// with its exact flag line, and client-report's line
	// carries the --mutation-audit value flag.
	code, out, _ := runCLI()
	if code != 0 {
		t.Fatalf("usage exit=%d", code)
	}
	for _, want := range []string{
		"  b0la-hunt3r mutation-audit [--json] [--fail-on-confirmed] [--fail-on-inconclusive] [--max-confirmed <n>] <cases.json>",
		"[--mutation-audit <mutation-audit.json>]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("usage missing %q", want)
		}
	}
}

func TestMenu16MutationAudit(t *testing.T) {
	code, out, errOut := runMenu("16\n../../../examples/mutation-audit.json\n")
	if code != 0 {
		t.Fatalf("[16] exit=%d stderr=%s\n%s", code, errOut, out)
	}
	for _, want := range []string{
		"[16] Mutation audit (mutation-audit)",
		"Mutation audit cases file: ",
		"mutation audit (offline)",
		"confirmed verb-swap-confirmed",
		"gate: PASS",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("[16] output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "CANARY-OWNER-7f3a9c1e") {
		t.Errorf("[16] leaked marker:\n%s", out)
	}
	// EOF at the file prompt fails cleanly, no hang.
	code, out, errOut = runMenuTimeout(t, "16\n")
	if code != 2 || !strings.Contains(out, "Mutation audit cases file: ") {
		t.Errorf("[16] EOF exit=%d stderr=%q", code, errOut)
	}
	// A missing file routes to the same clean refusal.
	if code, _, errOut := runMenu("16\n/nope/missing.json\n"); code != 2 ||
		!strings.Contains(errOut, "cannot read cases") {
		t.Errorf("[16] missing exit=%d stderr=%q", code, errOut)
	}
}

func TestClientReportMutationAuditEndToEnd(t *testing.T) {
	dir := t.TempDir()
	maPath := filepath.Join(dir, "mutation-audit.json")
	code, out, errOut := runCLI("mutation-audit", "--json", "--fail-on-confirmed",
		"--fail-on-inconclusive", "--max-confirmed=0",
		"../../../examples/mutation-audit.json")
	if code != 1 {
		t.Fatalf("mutation-audit gated exit=%d stderr=%s", code, errOut)
	}
	if err := os.WriteFile(maPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	pack := "../../../examples/client-report-sample-pack.json"
	for _, tc := range []struct{ format, heading string }{
		{"md", "## Mutation audit (mutation-audit)"},
		{"html", `id="mutation-audit-heading"`},
	} {
		code, out, errOut = runCLI("client-report", "--format", tc.format,
			"--mutation-audit", maPath, pack)
		if code != 0 {
			t.Fatalf("client-report %s exit=%d stderr=%s", tc.format, code, errOut)
		}
		for _, want := range []string{
			tc.heading,
			"Cases: 6; confirmed: 1; enforced: 1; spec_behaviour: 2; accepted_no_effect: 1; already_accessible: 0; inconclusive: 1",
			"confirmed present",
			"inconclusive present",
			"#0 verb_swap /api/orders/42 owner alice attacker bob baseline 403 mutated 200 marker true state_effect false",
			"confirmed means marker receipt or verified state effect in those records",
			"not proof the endpoint is safe",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("client-report %s missing %q:\n%s", tc.format, want, out)
			}
		}
		if strings.Contains(out, "CANARY-OWNER-7f3a9c1e") {
			t.Errorf("client-report %s leaked marker", tc.format)
		}
	}
	// Glued = form works too, and the flag may follow
	// the pack positional.
	if code, out, errOut := runCLI("client-report", "--mutation-audit="+maPath, pack); code != 0 ||
		!strings.Contains(out, "Mutation audit (mutation-audit)") {
		t.Errorf("glued --mutation-audit= exit=%d stderr=%s", code, errOut)
	}
	if code, out, errOut := runCLI("client-report", pack, "--mutation-audit", maPath); code != 0 ||
		!strings.Contains(out, "Mutation audit (mutation-audit)") {
		t.Errorf("trailing --mutation-audit exit=%d stderr=%s", code, errOut)
	}
}

func TestClientReportMutationAuditRefusals(t *testing.T) {
	dir := t.TempDir()
	pack := "../../../examples/client-report-sample-pack.json"
	_, maJSON, _ := runCLI("mutation-audit", "--json", "--fail-on-confirmed",
		"../../../examples/mutation-audit.json")
	maPath := filepath.Join(dir, "mutation-audit.json")
	if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	edited := func(name, from, to string) string {
		path := filepath.Join(dir, name)
		content := strings.Replace(maJSON, from, to, 1)
		if content == maJSON {
			t.Fatalf("edit %s did not apply (%q not found)", name, from)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bad := map[string][]string{
		"duplicate flag":  {"--mutation-audit", maPath, "--mutation-audit", maPath, pack},
		"duplicate glued": {"--mutation-audit=" + maPath, "--mutation-audit", maPath, pack},
		"empty glued":     {"--mutation-audit=", pack},
		"flag-like value": {"--mutation-audit", "--format", "md", pack},
		"missing value":   {pack, "--mutation-audit"},
		"missing file":    {"--mutation-audit", filepath.Join(dir, mutationAuditMarker+".json"), pack},
		"counts hand-edited": {"--mutation-audit",
			edited("counts.json", `"confirmed": 1`, `"confirmed": 0`), pack},
		"notice hand-edited": {"--mutation-audit",
			edited("notice.json", "no traffic was sent", "traffic was sent"), pack},
		"gate reason invented": {"--mutation-audit",
			edited("reason.json", "confirmed present", "confirmed leak present"), pack},
		"gate reason contradicts": {"--mutation-audit", edited("contra.json",
			"confirmed present", "confirmed 9 exceeds max 0"), pack},
		"confirmed without proof": {"--mutation-audit", edited("proof.json",
			`"marker_in_mutated": true`, `"marker_in_mutated": false`), pack},
		"verdict reason mismatch": {"--mutation-audit", edited("verdict.json",
			`"verdict": "confirmed"`, `"verdict": "enforced"`), pack},
		"row id duplicated": {"--mutation-audit", edited("dup.json",
			`"id": "override-delete-enforced"`, `"id": "verb-swap-confirmed"`), pack},
		"schema version forged": {"--mutation-audit",
			edited("schema.json", `"schema_version": 1`, `"schema_version": 2`), pack},
		"cases file not report": {"--mutation-audit",
			"../../../examples/mutation-audit.json", pack},
		"unknown report field": {"--mutation-audit", edited("unknown.json",
			`"schema_version": 1,`, `"schema_version": 1, "bogus": "`+mutationAuditMarker+`",`), pack},
	}
	for name, args := range bad {
		code, out, errOut := runCLI(append([]string{"client-report"}, args...)...)
		if code == 0 {
			t.Errorf("%s: accepted, want refusal:\n%s", name, out)
		}
		if strings.Contains(out+errOut, mutationAuditMarker) {
			t.Errorf("%s: marker echoed", name)
		}
	}
}

// Wave 2 (same lane, 2027-01-01): marker/planted
// values hiding in labels and paths (case variants,
// escaped forms, cross-case, placeholder markers),
// state-effect confirmation, and report-shape edges.

func TestMutationAuditMarkerInLabelsRedacted(t *testing.T) {
	mk := func(id, path, owner, attacker string) string {
		return fmt.Sprintf(`{"cases":[{"id":%q,"kind":"verb_swap","path":%q,`+
			`"owner":%q,"attacker":%q,"baseline_method":"GET","mutated_method":"PUT",`+
			`"private_markers":["%s"],`+
			`"baseline_response":{"status":403,"body":"forbidden"},`+
			`"mutated_response":{"status":200,"body":"{\"note\":\"%s\"}"}}]}`,
			id, path, owner, attacker, mutationAuditMarker, mutationAuditMarker)
	}
	// Marker forms in labels are refused by the producer
	// or redacted by the cmd layer (want -1: either,
	// never a leak); query/fragment secrets are scrubbed
	// by the cmd layer and must succeed.
	variants := map[string]struct {
		content string
		want    int
	}{
		"marker as id":       {mk(mutationAuditMarker, "/api/orders/42", "alice", "bob"), -1},
		"marker in id":       {mk("case-"+mutationAuditMarker, "/api/orders/42", "alice", "bob"), -1},
		"uppercase id":       {mk(strings.ToUpper(mutationAuditMarker), "/api/orders/42", "alice", "bob"), -1},
		"mixed case owner":   {mk("c1", "/api/orders/42", "LaNe-B-MuTaTiOn-MaRkEr-9F3", "bob"), -1},
		"marker as attacker": {mk("c1", "/api/orders/42", "alice", mutationAuditMarker), -1},
		"marker in path":     {mk("c1", "/api/"+mutationAuditMarker, "alice", "bob"), -1},
		"uppercase in path":  {mk("c1", "/api/"+strings.ToUpper(mutationAuditMarker), "alice", "bob"), -1},
		"path is marker":     {mk("c1", "/"+mutationAuditMarker, "alice", "bob"), -1},
		"fragment secret":    {mk("c1", "/api/orders/42#"+mutationAuditQuery, "alice", "bob"), 0},
		"query and fragment": {mk("c1", "/api/orders/42?token="+mutationAuditQuery+"#frag", "alice", "bob"), 0},
		"marker in query":    {mk("c1", "/api/orders/42?note="+mutationAuditMarker, "alice", "bob"), -1},
	}
	for name, tc := range variants {
		path := writeMutationAuditRaw(t, tc.content)
		for _, args := range [][]string{{path}, {"--json", path}} {
			code, out, errOut := runMutationAudit(args...)
			if tc.want >= 0 && code != tc.want {
				t.Fatalf("%s %v: exit=%d want %d stderr=%q", name, args, code, tc.want, errOut)
			}
			if code != 0 && code != 2 {
				t.Fatalf("%s %v: exit=%d stderr=%q", name, args, code, errOut)
			}
			if code == 2 && out != "" {
				t.Errorf("%s %v: refusal printed a report", name, args)
			}
			if strings.Contains(strings.ToLower(out+errOut), mutationAuditMarker) ||
				strings.Contains(out+errOut, mutationAuditQuery) {
				t.Errorf("%s %v: marker/query leaked:\n%s", name, args, out)
			}
			if code == 0 && !strings.Contains(out, "confirmed") {
				t.Errorf("%s %v: confirmed verdict lost:\n%s", name, args, out)
			}
		}
		code, jsonOut, _ := runMutationAudit("--json", path)
		if code != 0 {
			continue
		}
		// Genuine redacted JSON still converts and renders.
		if _, err := mutationAuditSummaryFromJSON([]byte(jsonOut)); err != nil {
			t.Errorf("%s: redacted report refused by conversion: %v", name, err)
		}
	}
}

func TestMutationAuditEscapedMarkerFormsRedacted(t *testing.T) {
	// Marker with characters that escape differently in
	// URLs, JSON and HTML. Labels/paths carrying any
	// escaped spelling must not print that spelling.
	marker := "lane b+<marker>&9"
	// Escaped marker forms in labels: producer refusal
	// or cmd-layer redaction (want -1), never a leak.
	forms := map[string]struct {
		form string
		want int
	}{
		"query escaped":   {"lane+b%2B%3Cmarker%3E%269", 2},
		"query lower hex": {"lane+b%2b%3cmarker%3e%269", 0},
		"path escaped":    {"lane%20b+%3Cmarker%3E&9", 0},
		"json escaped":    {`lane b+\u003cmarker\u003e\u00269`, 2},
		"html escaped":    {"lane b+&lt;marker&gt;&amp;9", 0},
	}
	for name, tc := range forms {
		form := tc.form
		content := fmt.Sprintf(`{"cases":[{"id":"e1","kind":"verb_swap",`+
			`"path":"/api/orders/42","owner":%q,"attacker":"bob",`+
			`"baseline_method":"GET","mutated_method":"PUT",`+
			`"private_markers":[%q],`+
			`"baseline_response":{"status":403,"body":"forbidden"},`+
			`"mutated_response":{"status":200,"body":%q}}]}`,
			form, marker, `{"note":"`+marker+`"}`)
		path := writeMutationAuditRaw(t, content)
		for _, args := range [][]string{{path}, {"--json", path}} {
			code, out, errOut := runMutationAudit(args...)
			if code != 0 && code != 2 {
				t.Fatalf("%s %v: exit=%d stderr=%q", name, args, code, errOut)
			}
			if code == 2 && out != "" {
				t.Errorf("%s %v: refusal printed a report", name, args)
			}
			if strings.Contains(strings.ToLower(out), strings.ToLower(form)) ||
				strings.Contains(out, marker) {
				t.Errorf("%s %v: escaped marker leaked:\n%s", name, args, out)
			}
		}
	}
}

func TestMutationAuditCrossCaseAndDuplicateRedaction(t *testing.T) {
	// Case 2's path carries case 1's marker: the
	// producer checks labels per case, so cross-case
	// redaction is the cmd layer's job.
	other := "lane-b-other-marker-4c2"
	content := fmt.Sprintf(`{"cases":[`+
		`{"id":"%s","kind":"verb_swap","path":"/api/a/1","owner":"alice","attacker":"bob",`+
		`"baseline_method":"GET","mutated_method":"PUT","private_markers":["%s"],`+
		`"baseline_response":{"status":403,"body":"x"},`+
		`"mutated_response":{"status":200,"body":"%s"}},`+
		`{"id":"%s","kind":"verb_swap","path":"/api/b/%s","owner":"carol","attacker":"dave",`+
		`"baseline_method":"GET","mutated_method":"PUT","private_markers":["%s"],`+
		`"baseline_response":{"status":403,"body":"x"},`+
		`"mutated_response":{"status":200,"body":"%s"}}]}`,
		"case-a", mutationAuditMarker, mutationAuditMarker,
		"case-b", mutationAuditMarker, other, other)
	path := writeMutationAuditRaw(t, content)
	code, out, errOut := runMutationAudit("--json", path)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut)
	}
	for _, secret := range []string{mutationAuditMarker, other} {
		if strings.Contains(strings.ToLower(out), secret) {
			t.Errorf("cross-case marker %q leaked:\n%s", secret, out)
		}
	}
	sum, err := mutationAuditSummaryFromJSON([]byte(out))
	if err != nil {
		t.Fatalf("genuine report refused by conversion: %v", err)
	}
	if sum.Total != 2 || sum.Confirmed != 2 || len(sum.ConfirmedLine) != 2 {
		t.Errorf("summary wrong: %+v", sum)
	}
	// And through client-report in both formats.
	dir := t.TempDir()
	maPath := filepath.Join(dir, "ma.json")
	if err := os.WriteFile(maPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, report, errOut := runCLI("client-report", "--format", format,
			"--mutation-audit", maPath, "../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		if strings.Contains(strings.ToLower(report), mutationAuditMarker) ||
			strings.Contains(strings.ToLower(report), other) {
			t.Errorf("%s client report leaked marker", format)
		}
	}
}

func TestMutationAuditPlaceholderMarkers(t *testing.T) {
	// A marker that is (or contains) the redaction
	// placeholder must not survive inside it, and the
	// report must still convert.
	for _, marker := range []string{"redacted", "[redacted]", "redacted-value-1"} {
		content := fmt.Sprintf(`{"cases":[{"id":%q,"kind":"verb_swap",`+
			`"path":"/api/orders/42","owner":"alice","attacker":"bob",`+
			`"baseline_method":"GET","mutated_method":"PUT",`+
			`"private_markers":[%q],`+
			`"baseline_response":{"status":403,"body":"x"},`+
			`"mutated_response":{"status":200,"body":%q}}]}`,
			strings.ToUpper(marker), marker, marker)
		path := writeMutationAuditRaw(t, content)
		code, out, errOut := runMutationAudit("--json", path)
		if code == 2 {
			// Producer refusal is fail-closed; the exact
			// placeholder behaviour is pinned directly on
			// the redactor below.
			if out != "" || strings.Contains(strings.ToLower(errOut), marker) {
				t.Errorf("marker %q: refusal leaked: %q %q", marker, out, errOut)
			}
			continue
		}
		if code != 0 {
			t.Fatalf("marker %q: exit=%d stderr=%q", marker, code, errOut)
		}
		var rep struct {
			Rows []struct {
				ID string `json:"id"`
			} `json:"rows"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(rep.Rows[0].ID), marker) {
			t.Errorf("marker %q survived in id %q", marker, rep.Rows[0].ID)
		}
		if rep.Rows[0].ID == "" {
			t.Errorf("marker %q: id redacted to empty", marker)
		}
		if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
			t.Errorf("marker %q: report refused by conversion: %v", marker, err)
		}
	}
}

func TestMutationAuditPlantedValueStateEffect(t *testing.T) {
	// Write confirmation by planted value in read-back:
	// confirmed, state_effect=true, and neither the
	// planted value nor the marker prints — even when
	// the planted value hides in the owner label.
	content := fmt.Sprintf(`{"cases":[{"id":"plant-1","kind":"duplicate_field",`+
		`"path":"/api/orders/42","owner":"%s","attacker":"bob",`+
		`"baseline_method":"PUT","mutated_method":"PUT",`+
		`"private_markers":["%s"],"planted_value":"%s",`+
		`"baseline_response":{"status":403,"body":"forbidden"},`+
		`"mutated_response":{"status":200,"body":"{\"ok\":true}"},`+
		`"readback_before":{"status":200,"body":"{\"note\":\"original\"}"},`+
		`"readback_after":{"status":200,"body":"{\"note\":\"%s\"}"}}]}`,
		"alice", mutationAuditMarker,
		mutationAuditPlanted, mutationAuditPlanted)
	path := writeMutationAuditRaw(t, content)
	for _, args := range [][]string{{path}, {"--json", path},
		{"--fail-on-confirmed", path}} {
		code, out, errOut := runMutationAudit(args...)
		want := 0
		if len(args) > 1 && args[0] == "--fail-on-confirmed" {
			want = 1
		}
		if code != want {
			t.Errorf("%v: exit=%d want %d stderr=%q", args, code, want, errOut)
		}
		if !strings.Contains(out, "confirmed") || !strings.Contains(out, "state_effect") {
			t.Errorf("%v: state-effect confirmation missing:\n%s", args, out)
		}
		for _, secret := range []string{mutationAuditMarker, mutationAuditPlanted} {
			if strings.Contains(out+errOut, secret) {
				t.Errorf("%v: %q leaked:\n%s", args, secret, out)
			}
		}
	}
	// Delete confirmation: marker object readable before,
	// refused after, mutated DELETE accepted.
	del := fmt.Sprintf(`{"cases":[{"id":"del-1","kind":"method_override",`+
		`"path":"/api/orders/42","owner":"alice","attacker":"bob",`+
		`"baseline_method":"DELETE","mutated_method":"POST","override":"DELETE",`+
		`"private_markers":["%s"],`+
		`"baseline_response":{"status":403,"body":"forbidden"},`+
		`"mutated_response":{"status":200,"body":"{\"ok\":true}"},`+
		`"readback_before":{"status":200,"body":"%s"},`+
		`"readback_after":{"status":404,"body":"gone"}}]}`,
		mutationAuditMarker, mutationAuditMarker)
	code, out, errOut := runMutationAudit(writeMutationAuditRaw(t, del))
	if code != 0 || !strings.Contains(out, "confirmed del-1 method_override") ||
		!strings.Contains(out, "state_effect=true") {
		t.Errorf("delete state effect exit=%d stderr=%q:\n%s", code, errOut, out)
	}
	if strings.Contains(out, mutationAuditMarker) {
		t.Errorf("delete case leaked marker:\n%s", out)
	}
}

func TestMutationAuditEachVerdictClientReport(t *testing.T) {
	for _, kind := range []string{
		"confirmed", "enforced", "spec_behaviour",
		"accepted_no_effect", "already_accessible", "inconclusive",
	} {
		dir := t.TempDir()
		code, maJSON, errOut := runMutationAudit("--json", writeMutationAuditCases(t, kind))
		if code != 0 {
			t.Fatalf("%s: exit=%d stderr=%q", kind, code, errOut)
		}
		maPath := filepath.Join(dir, "ma.json")
		if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, format := range []string{"md", "html"} {
			code, out, errOut2 := runCLI("client-report", "--format", format,
				"--mutation-audit", maPath,
				"../../../examples/client-report-sample-pack.json")
			if code != 0 {
				t.Fatalf("%s %s exit=%d stderr=%s", kind, format, code, errOut2)
			}
			counts := map[string]string{
				"confirmed":          "Cases: 1; confirmed: 1; enforced: 0; spec_behaviour: 0; accepted_no_effect: 0; already_accessible: 0; inconclusive: 0",
				"enforced":           "Cases: 1; confirmed: 0; enforced: 1; spec_behaviour: 0; accepted_no_effect: 0; already_accessible: 0; inconclusive: 0",
				"spec_behaviour":     "Cases: 1; confirmed: 0; enforced: 0; spec_behaviour: 1; accepted_no_effect: 0; already_accessible: 0; inconclusive: 0",
				"accepted_no_effect": "Cases: 1; confirmed: 0; enforced: 0; spec_behaviour: 0; accepted_no_effect: 1; already_accessible: 0; inconclusive: 0",
				"already_accessible": "Cases: 1; confirmed: 0; enforced: 0; spec_behaviour: 0; accepted_no_effect: 0; already_accessible: 1; inconclusive: 0",
				"inconclusive":       "Cases: 1; confirmed: 0; enforced: 0; spec_behaviour: 0; accepted_no_effect: 0; already_accessible: 0; inconclusive: 1",
			}[kind]
			if !strings.Contains(out, counts) {
				t.Errorf("%s %s: counts line missing %q", kind, format, counts)
			}
			if strings.Contains(out, mutationAuditMarker) ||
				strings.Contains(out, mutationAuditQuery) {
				t.Errorf("%s %s: marker/query leaked into client report", kind, format)
			}
		}
	}
}

func TestClientReportMutationAuditConfirmedCap(t *testing.T) {
	// 60 confirmed cases: conversion lists 50 rows and
	// the section must say it is showing a subset.
	var cases []string
	for i := 0; i < 60; i++ {
		one := mutationAuditCaseJSON("confirmed")
		one = strings.Replace(one, `"id":"c-confirmed"`, fmt.Sprintf(`"id":"c-%d"`, i), 1)
		one = strings.TrimSuffix(strings.TrimPrefix(one, `{"cases":[`), `]}`)
		cases = append(cases, one)
	}
	dir := t.TempDir()
	casesPath := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(casesPath,
		[]byte(`{"cases":[`+strings.Join(cases, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("mutation-audit", "--json", casesPath)
	if code != 0 {
		t.Fatalf("mutation-audit exit=%d stderr=%s", code, errOut)
	}
	maPath := filepath.Join(dir, "mutation-audit.json")
	if err := os.WriteFile(maPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut = runCLI("client-report", "--format", format,
			"--mutation-audit", maPath, "../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("client-report %s exit=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "Confirmed rows (showing 50 of 60)") {
			t.Errorf("client-report %s missing subset note", format)
		}
		if n := strings.Count(out, "verb_swap /api/orders/42 owner alice"); n != 50 {
			t.Errorf("client-report %s lists %d confirmed rows, want 50", format, n)
		}
		if strings.Contains(out, mutationAuditMarker) ||
			strings.Contains(out, mutationAuditQuery) {
			t.Errorf("client-report %s leaked marker/query", format)
		}
	}
}

func TestClientReportMutationAuditHandEditedLabels(t *testing.T) {
	// A hand-edited report whose confirmed row carries
	// markup in the owner label and a secret in the path
	// query: the client report must escape/redact both,
	// never print them raw.
	dir := t.TempDir()
	_, maJSON, _ := runCLI("mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	edited := strings.Replace(maJSON, `"owner": "alice"`,
		`"owner": "<script>alert(1)</script>"`, 1)
	edited = strings.Replace(edited, `"path": "/api/orders/42"`,
		`"path": "/api/orders/42?token=`+mutationAuditQuery+`"`, 1)
	if edited == maJSON {
		t.Fatal("edits did not apply")
	}
	maPath := filepath.Join(dir, "edited.json")
	if err := os.WriteFile(maPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		for _, leak := range []string{"<script>alert(1)</script>", mutationAuditQuery} {
			if strings.Contains(out+errOut, leak) {
				t.Errorf("%s leaked hand-edited %q (exit=%d):\n%s", format, leak, code, out)
			}
		}
	}
}

// Wave 3 (same lane, 2027-01-01): every gate-flag
// combination converts, input shapes, failing writer,
// matrix-only and --out client reports, combined audit
// sections, a deterministic flag property sweep, and
// the case-count cap.

func TestMutationAuditAllGateCombosConvert(t *testing.T) {
	flags := []string{"--fail-on-confirmed", "--fail-on-inconclusive",
		"--max-confirmed=0", "--max-confirmed=1"}
	dir := t.TempDir()
	for mask := 0; mask < 1<<len(flags); mask++ {
		var args []string
		for i, f := range flags {
			if mask&(1<<i) != 0 {
				args = append(args, f)
			}
		}
		// Both max forms together would be a duplicate;
		// that combination is a usage refusal, not a gate.
		if mask&(1<<2) != 0 && mask&(1<<3) != 0 {
			continue
		}
		code, out, errOut := runMutationAudit(
			append(append([]string{"--json"}, args...),
				"../../../examples/mutation-audit.json")...)
		if code != 0 && code != 1 {
			t.Fatalf("mask %d args %v: exit=%d stderr=%q", mask, args, code, errOut)
		}
		sum, err := mutationAuditSummaryFromJSON([]byte(out))
		if err != nil {
			t.Fatalf("mask %d args %v: conversion refused genuine report: %v",
				mask, args, err)
		}
		if (code == 1) != sum.GateTripped {
			t.Errorf("mask %d: exit=%d but GateTripped=%v", mask, code, sum.GateTripped)
		}
		maPath := filepath.Join(dir, "ma.json")
		if err := os.WriteFile(maPath, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		code, report, errOut2 := runCLI("client-report", "--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("mask %d args %v: client-report exit=%d stderr=%s",
				mask, args, code, errOut2)
		}
		if sum.GateTripped && !strings.Contains(report, "Gate: **tripped**") {
			t.Errorf("mask %d: tripped gate not rendered", mask)
		}
		if !sum.GateTripped && strings.Contains(report, "Gate: **tripped**") {
			t.Errorf("mask %d: untripped gate rendered as tripped", mask)
		}
	}
}

func TestMutationAuditInputShapes(t *testing.T) {
	dir := t.TempDir()
	// Whitespace-padded JSON is fine; a BOM is not JSON.
	padded := filepath.Join(dir, "padded.json")
	if err := os.WriteFile(padded,
		[]byte(" \r\n\t"+mutationAuditCaseJSON("enforced")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runMutationAudit(padded); code != 0 {
		t.Errorf("padded JSON exit=%d stderr=%q", code, errOut)
	}
	bom := filepath.Join(dir, "bom.json")
	if err := os.WriteFile(bom,
		append([]byte{0xef, 0xbb, 0xbf}, mutationAuditCaseJSON("enforced")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runMutationAudit(bom); code != 2 || out != "" {
		t.Errorf("BOM JSON exit=%d out=%q, want 2/empty", code, out)
	}
	// Oversized input is refused by bound, not loaded whole.
	big := filepath.Join(dir, "big.json")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(32<<20 + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if code, out, _ := runMutationAudit(big); code != 2 || out != "" {
		t.Errorf("oversized exit=%d out=%q, want 2/empty", code, out)
	}
	// A symlink to a real cases file works; a dangling
	// symlink is a clean refusal with no path echo.
	real := writeMutationAuditCases(t, "enforced")
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runMutationAudit(link); code != 0 {
		t.Errorf("symlink exit=%d stderr=%q", code, errOut)
	}
	dangling := filepath.Join(dir, mutationAuditMarker+"-dangling.json")
	if err := os.Symlink(filepath.Join(dir, "gone.json"), dangling); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runMutationAudit(dangling)
	if code != 2 || out != "" || strings.Contains(errOut, mutationAuditMarker) {
		t.Errorf("dangling symlink exit=%d out=%q err=%q", code, out, errOut)
	}
}

type mutationAuditErrWriter struct{}

func (mutationAuditErrWriter) Write([]byte) (int, error) {
	return 0, fmt.Errorf("write failed")
}

func TestMutationAuditFailingWriter(t *testing.T) {
	path := writeMutationAuditCases(t, "enforced")
	var errb bytes.Buffer
	code := cmdMutationAudit([]string{"--json", path}, mutationAuditErrWriter{}, &errb)
	if code != 2 {
		t.Errorf("JSON failing writer exit=%d, want 2", code)
	}
	if strings.Contains(errb.String(), mutationAuditMarker) {
		t.Errorf("writer error echoes marker: %q", errb.String())
	}
}

func TestClientReportMutationAuditOutFileAndMatrixOnly(t *testing.T) {
	dir := t.TempDir()
	_, maJSON, _ := runCLI("mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	maPath := filepath.Join(dir, "ma.json")
	if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "report.html")
	code, out, errOut := runCLI("client-report", "--format", "html",
		"--mutation-audit", maPath, "--out", outPath,
		"../../../examples/client-report-sample-pack.json")
	if code != 0 {
		t.Fatalf("--out exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "client report written") {
		t.Errorf("stdout confirmation missing: %q", out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `id="mutation-audit-heading"`) ||
		strings.Contains(string(raw), "CANARY-OWNER-7f3a9c1e") {
		t.Errorf("written report wrong or leaking:\n%s", raw)
	}
	// Matrix-only report (no pack) still renders it.
	code, out, errOut = runCLI("client-report",
		"--matrix", "../../../examples/client-report-sample-matrix.json",
		"--mutation-audit", maPath)
	if code != 0 {
		t.Fatalf("matrix-only exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Mutation audit (mutation-audit)") {
		t.Errorf("matrix-only report missing mutation audit section:\n%s", out)
	}
}

func TestClientReportNormAndMutationAuditTogether(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, args ...string) string {
		code, out, errOut := runCLI(args...)
		if code != 0 && code != 1 {
			t.Fatalf("%v exit=%d stderr=%s", args, code, errOut)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	naPath := write("na.json", "norm-audit", "--json",
		"../../../examples/norm-audit.json")
	maPath := write("ma.json", "mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--norm-audit", naPath, "--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		naIdx := strings.Index(out, "Normalisation audit (norm-audit)")
		maIdx := strings.Index(out, "Mutation audit (mutation-audit)")
		if naIdx < 0 || maIdx < 0 || maIdx < naIdx {
			t.Errorf("%s: sections missing or out of order (na=%d ma=%d)",
				format, naIdx, maIdx)
		}
		for _, secret := range []string{"alice-private-note-xyz", "CANARY-OWNER-7f3a9c1e"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s: %q leaked", format, secret)
			}
		}
	}
}

func TestMutationAuditSummaryFromJSONUnits(t *testing.T) {
	_, maJSON, _ := runCLI("mutation-audit", "--json", "--fail-on-confirmed",
		"../../../examples/mutation-audit.json")
	sum, err := mutationAuditSummaryFromJSON([]byte(maJSON))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 6 || sum.Confirmed != 1 || sum.Enforced != 1 ||
		sum.SpecBehaviour != 2 || sum.AcceptedNoEffect != 1 ||
		sum.AlreadyAccessible != 0 || sum.Inconclusive != 1 ||
		!sum.GateTripped || len(sum.GateReasons) != 1 ||
		len(sum.ConfirmedLine) != 1 {
		t.Errorf("summary fields wrong: %+v", sum)
	}
	if sum.ConfirmedLine[0] !=
		"#0 verb_swap /api/orders/42 owner alice attacker bob baseline 403 mutated 200 marker true state_effect false" {
		t.Errorf("confirmed line wrong: %q", sum.ConfirmedLine[0])
	}
	for name, raw := range map[string]string{
		"empty": "", "null": "null", "array": "[]",
		"trailing":         maJSON + " {}",
		"cases not report": mutationAuditCaseJSON("confirmed"),
	} {
		if _, err := mutationAuditSummaryFromJSON([]byte(raw)); err == nil {
			t.Errorf("%s: conversion accepted", name)
		} else if strings.Contains(err.Error(), mutationAuditMarker) {
			t.Errorf("%s: conversion error echoes marker: %v", name, err)
		}
	}
}

func TestMutationAuditFlagCombinationProperty(t *testing.T) {
	path := writeMutationAuditCases(t, "confirmed")
	tokens := []string{
		"--json", "--fail-on-confirmed", "--fail-on-inconclusive",
		"--max-confirmed=0", "--max-confirmed=1",
		"--max-confirmed", "0", "--bogus", "--json=true", "-", path, "",
	}
	// Fixed-seed LCG: reproducible combinations, no
	// reliance on test-order randomness.
	seed := uint32(20270101)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	for i := 0; i < 400; i++ {
		var args []string
		for j, n := 0, next(6); j < n; j++ {
			args = append(args, tokens[next(len(tokens))])
		}
		code, out, errOut := runMutationAudit(args...)
		if code < 0 || code > 2 {
			t.Fatalf("args %q: exit %d outside 0..2", args, code)
		}
		if strings.Contains(strings.ToLower(out+errOut), mutationAuditMarker) ||
			strings.Contains(out+errOut, mutationAuditQuery) {
			t.Fatalf("args %q: marker/query leaked (exit=%d):\n%s%s", args, code, out, errOut)
		}
		if code == 2 && out != "" {
			t.Fatalf("args %q: refusal printed a report:\n%s", args, out)
		}
		if code != 2 && !strings.Contains(out, "confirmed") {
			t.Fatalf("args %q: success without report:\n%s", args, out)
		}
	}
}

func TestMutationAuditMaxConfirmedBoundaryTwo(t *testing.T) {
	one := mutationAuditCaseJSON("confirmed")
	strip := func(s, id string) string {
		s = strings.Replace(s, `"id":"c-confirmed"`, `"id":"`+id+`"`, 1)
		return strings.TrimSuffix(strings.TrimPrefix(s, `{"cases":[`), `]}`)
	}
	path := writeMutationAuditRaw(t,
		`{"cases":[`+strip(one, "d1")+","+strip(one, "d2")+`]}`)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--max-confirmed=1", path}, 1},
		{[]string{"--max-confirmed=2", path}, 0},
		{[]string{"--max-confirmed", "2", "--json", path}, 0},
	} {
		code, out, errOut := runMutationAudit(tc.args...)
		if code != tc.want {
			t.Errorf("%v: exit=%d want %d stderr=%q", tc.args, code, tc.want, errOut)
		}
		if tc.want == 1 && !strings.Contains(out, "confirmed 2 exceeds max 1") {
			t.Errorf("%v: exceeds reason missing:\n%s", tc.args, out)
		}
	}
}

func TestMutationAuditCaseCountCap(t *testing.T) {
	one := strings.TrimSuffix(strings.TrimPrefix(
		mutationAuditCaseJSON("enforced"), `{"cases":[`), `]}`)
	var b strings.Builder
	b.WriteString(`{"cases":[`)
	for i := 0; i < 10001; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strings.Replace(one, `"id":"c-enforced"`,
			fmt.Sprintf(`"id":"c-%d"`, i), 1))
	}
	b.WriteString(`]}`)
	path := writeMutationAuditRaw(t, b.String())
	code, out, errOut := runMutationAudit("--json", path)
	if code != 2 || out != "" {
		t.Errorf("10001 cases exit=%d out=%q, want 2/empty", code, out)
	}
	if strings.Contains(errOut, mutationAuditMarker) {
		t.Errorf("cap refusal echoes marker: %q", errOut)
	}
}

func BenchmarkMutationAuditCLIExample(b *testing.B) {
	var out, errb bytes.Buffer
	for i := 0; i < b.N; i++ {
		out.Reset()
		errb.Reset()
		if code := cmdMutationAudit(
			[]string{"--json", "../../../examples/mutation-audit.json"},
			&out, &errb); code != 0 {
			b.Fatalf("exit=%d stderr=%s", code, errb.String())
		}
	}
}

// Wave 4 (same lane, 2027-01-01): redaction edge
// cases — regex-metachar and Unicode markers,
// overlapping markers, a marker that is a substring of
// the fixed notice, and menu whitespace handling.

func TestMutationAuditMarkerRedactionEdges(t *testing.T) {
	mk := func(marker, id string) string {
		return fmt.Sprintf(`{"cases":[{"id":%q,"kind":"verb_swap",`+
			`"path":"/api/orders/42","owner":"alice","attacker":"bob",`+
			`"baseline_method":"GET","mutated_method":"PUT",`+
			`"private_markers":[%q],`+
			`"baseline_response":{"status":403,"body":"x"},`+
			`"mutated_response":{"status":200,"body":%q}}]}`,
			id, marker, marker)
	}
	cases := []struct{ name, marker, id string }{
		{"regex metachars", "a+b*c?d(e)[f]", "case-A+B*C?D(E)[F]"},
		{"unicode case variant", "café-marker-1", "CAFÉ-MARKER-1"},
		{"marker repeated in id", mutationAuditMarker,
			strings.ToUpper(mutationAuditMarker) + "-" + strings.ToUpper(mutationAuditMarker)},
	}
	for _, tc := range cases {
		path := writeMutationAuditRaw(t, mk(tc.marker, tc.id))
		for _, args := range [][]string{{path}, {"--json", path}} {
			code, out, errOut := runMutationAudit(args...)
			if code != 0 && code != 2 {
				t.Fatalf("%s %v: exit=%d stderr=%q", tc.name, args, code, errOut)
			}
			if strings.Contains(strings.ToLower(out+errOut), strings.ToLower(tc.marker)) {
				t.Errorf("%s %v: marker leaked:\n%s", tc.name, args, out)
			}
		}
		if code, jsonOut, _ := runMutationAudit("--json", path); code == 0 {
			if _, err := mutationAuditSummaryFromJSON([]byte(jsonOut)); err != nil {
				t.Errorf("%s: report refused by conversion: %v", tc.name, err)
			}
		}
	}

	// Overlapping markers: longest first, so neither the
	// long marker nor its short suffix survives in the id.
	long, short := "marker-abcdef-123", "abcdef-123"
	content := fmt.Sprintf(`{"cases":[{"id":%q,"kind":"verb_swap",`+
		`"path":"/api/orders/42","owner":"alice","attacker":"bob",`+
		`"baseline_method":"GET","mutated_method":"PUT",`+
		`"private_markers":[%q,%q],`+
		`"baseline_response":{"status":403,"body":"x"},`+
		`"mutated_response":{"status":200,"body":%q}}]}`,
		"overlap-1", short, long, long)
	path := writeMutationAuditRaw(t, content)
	code, out, errOut := runMutationAudit("--json", path)
	if code != 0 {
		t.Fatalf("overlapping: exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, long) || strings.Contains(out, short) {
		t.Errorf("overlapping marker leaked:\n%s", out)
	}
	if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
		t.Errorf("overlapping: report refused by conversion: %v", err)
	}

	// A marker that is a substring of the fixed notice
	// ("mutation"): the notice must survive intact or
	// client-report would refuse a genuine report.
	path = writeMutationAuditRaw(t, mk("mutation", "case-1"))
	code, out, errOut = runMutationAudit("--json", path)
	if code != 0 {
		t.Fatalf("notice substring: exit=%d stderr=%q", code, errOut)
	}
	var rep struct {
		Notice string `json:"notice"`
		Rows   []struct {
			ID string `json:"id"`
		} `json:"rows"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.Notice, "Offline mutation audit only") {
		t.Errorf("fixed notice was redacted: %q", rep.Notice)
	}
	if rep.Rows[0].ID != "case-1" {
		t.Errorf("id changed unexpectedly: %q", rep.Rows[0].ID)
	}
	if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
		t.Errorf("notice substring: report refused by conversion: %v", err)
	}
}

func TestMutationAuditPathAndLabelShapes(t *testing.T) {
	mk := func(path, owner, attacker string) string {
		return fmt.Sprintf(`{"cases":[{"id":"s1","kind":"verb_swap","path":%q,`+
			`"owner":%q,"attacker":%q,"baseline_method":"GET","mutated_method":"PUT",`+
			`"private_markers":["%s"],`+
			`"baseline_response":{"status":403,"body":"x"},`+
			`"mutated_response":{"status":200,"body":"%s"}}]}`,
			path, owner, attacker, mutationAuditMarker, mutationAuditMarker)
	}
	// Trailing ?/# and query-only paths scrub to a valid
	// /-path and still convert.
	for name, content := range map[string]string{
		"trailing question": mk("/api/orders/42?", "alice", "bob"),
		"query only":        mk("/?token="+mutationAuditQuery, "alice", "bob"),
		"fragment only":     mk("/#"+mutationAuditQuery, "alice", "bob"),
	} {
		path := writeMutationAuditRaw(t, content)
		code, out, errOut := runMutationAudit("--json", path)
		if code != 0 {
			t.Fatalf("%s: exit=%d stderr=%q", name, code, errOut)
		}
		if strings.Contains(strings.ToLower(out), mutationAuditMarker) ||
			strings.Contains(out, mutationAuditQuery) {
			t.Errorf("%s: marker/query leaked:\n%s", name, out)
		}
		if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
			t.Errorf("%s: report refused by conversion: %v", name, err)
		}
	}
}

func TestMenu16WhitespaceAndCRLF(t *testing.T) {
	// Surrounding whitespace on both lines is trimmed by
	// the menu prompts.
	code, out, errOut := runMenu(" 16 \n  ../../../examples/mutation-audit.json  \n")
	if code != 0 || !strings.Contains(out, "gate: PASS") {
		t.Errorf("[16] whitespace exit=%d stderr=%q:\n%s", code, errOut, out)
	}
	// CRLF line endings route the same way.
	code, out, errOut = runMenu("16\r\n../../../examples/mutation-audit.json\r\n")
	if code != 0 || !strings.Contains(out, "gate: PASS") {
		t.Errorf("[16] CRLF exit=%d stderr=%q:\n%s", code, errOut, out)
	}
}

func TestClientReportMutationAuditDirectoryRefused(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := runCLI("client-report", "--mutation-audit", dir,
		"../../../examples/client-report-sample-pack.json")
	if code == 0 {
		t.Errorf("directory accepted:\n%s", out)
	}
	if strings.Contains(errOut, dir) {
		t.Errorf("error echoes directory path: %q", errOut)
	}
}

// Wave 5 (same lane, 2027-01-01): many distinct
// markers at scale — redaction must stay correct (and
// finish) when every case declares its own marker and
// carries it in the mutated body.

func TestMutationAuditManyDistinctMarkers(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{"cases":[`)
	for i := 0; i < 500; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		marker := fmt.Sprintf("lane-b-marker-%04d", i)
		fmt.Fprintf(&b, `{"id":%q,"kind":"verb_swap","path":"/api/orders/%d",`+
			`"owner":"alice","attacker":"bob","baseline_method":"GET",`+
			`"mutated_method":"PUT","private_markers":[%q],`+
			`"baseline_response":{"status":403,"body":"x"},`+
			`"mutated_response":{"status":200,"body":%q}}`,
			fmt.Sprintf("c-%d", i), i, marker, marker)
	}
	b.WriteString(`]}`)
	path := writeMutationAuditRaw(t, b.String())
	code, out, errOut := runMutationAudit("--json", "--max-confirmed=500", path)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "lane-b-marker-") {
		t.Errorf("a distinct marker leaked at scale")
	}
	sum, err := mutationAuditSummaryFromJSON([]byte(out))
	if err != nil {
		t.Fatalf("report refused by conversion: %v", err)
	}
	if sum.Total != 500 || sum.Confirmed != 500 || len(sum.ConfirmedLine) != 50 {
		t.Errorf("summary wrong: total=%d confirmed=%d lines=%d",
			sum.Total, sum.Confirmed, len(sum.ConfirmedLine))
	}
}

// Wave 6 (same lane, 2027-01-01): determinism, flag
// order, taxonomy combination, and forged gate/index
// shapes in a hand-edited report.

func TestMutationAuditDeterministicAndFlagOrder(t *testing.T) {
	example := "../../../examples/mutation-audit.json"
	_, first, _ := runMutationAudit("--json", "--fail-on-confirmed", example)
	_, second, _ := runMutationAudit("--fail-on-confirmed", "--json", example)
	_, third, _ := runMutationAudit(example, "--json", "--fail-on-confirmed")
	if first != second || first != third {
		t.Errorf("flag order changed JSON output")
	}
	_, text1, _ := runMutationAudit(example)
	_, text2, _ := runMutationAudit(example)
	if text1 != text2 {
		t.Errorf("text output not deterministic")
	}
	// Menu [16] runs ungated: confirmed cases still exit
	// 0 there, the gate flags are CLI-only.
	code, out, _ := runMenu("16\n../../../examples/mutation-audit.json\n")
	if code != 0 || !strings.Contains(out, "confirmed 1") {
		t.Errorf("menu [16] gated unexpectedly exit=%d:\n%s", code, out)
	}
}

func TestClientReportMutationAuditWithTaxonomy(t *testing.T) {
	dir := t.TempDir()
	_, maJSON, _ := runCLI("mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	maPath := filepath.Join(dir, "ma.json")
	if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--taxonomy", "--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "Mutation audit (mutation-audit)") {
			t.Errorf("%s: mutation section missing with taxonomy", format)
		}
		if strings.Contains(out, "CANARY-OWNER-7f3a9c1e") {
			t.Errorf("%s: marker leaked with taxonomy", format)
		}
	}
}

func TestClientReportMutationAuditForgedGateAndIndex(t *testing.T) {
	dir := t.TempDir()
	pack := "../../../examples/client-report-sample-pack.json"
	_, maJSON, _ := runCLI("mutation-audit", "--json", "--fail-on-confirmed",
		"--fail-on-inconclusive", "../../../examples/mutation-audit.json")
	edited := func(name, from, to string) string {
		content := strings.Replace(maJSON, from, to, 1)
		if content == maJSON {
			t.Fatalf("edit %s did not apply (%q)", name, from)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bad := map[string]string{
		"tripped false with reasons": edited("gate1.json",
			`"tripped": true`, `"tripped": false`),
		"reason duplicated": edited("gate2.json",
			`"inconclusive present"`, `"confirmed present"`),
		"row index forged": edited("index.json",
			`"index": 1`, `"index": 7`),
		"total forged": edited("total.json",
			`"total_cases": 6`, `"total_cases": 7`),
		"kind forged": edited("kind.json",
			`"kind": "verb_swap"`, `"kind": "teleport"`),
		"status forged": edited("status.json",
			`"mutated_status": 200`, `"mutated_status": 99`),
		"path relative": edited("path.json",
			`"path": "/api/orders/42"`, `"path": "api/orders/42"`),
		"reason forged": edited("reason.json",
			"status alone never confirms", "status alone confirms"),
	}
	for name, path := range bad {
		code, out, errOut := runCLI("client-report",
			"--mutation-audit", path, pack)
		if code == 0 {
			t.Errorf("%s: forged report accepted:\n%s", name, out)
		}
		if strings.Contains(out+errOut, "CANARY-OWNER-7f3a9c1e") {
			t.Errorf("%s: marker echoed", name)
		}
	}
}

// Wave 7 (same lane, 2027-01-01): direct unit tests
// for the cmd-layer redactor. The producer refuses
// marker forms in labels, so these pin the defence in
// depth exactly: if a marker ever reaches a row, it
// still cannot print, and the report stays convertible.

func TestRedactMutationAuditMarkersDirect(t *testing.T) {
	other := "lane-b-other-marker-4c2"
	rep := mutationaudit.Report{Rows: []mutationaudit.Row{
		{Index: 0, ID: mutationAuditMarker, Path: "/api/a/1?token=" + mutationAuditQuery,
			Owner: strings.ToUpper(mutationAuditMarker), Attacker: "bob"},
		{Index: 1, ID: other, Path: "/api/b/" + mutationAuditMarker,
			Owner: "carol", Attacker: other + "-x"},
		{Index: 2, ID: "[redacted]", Path: "/" + mutationAuditMarker,
			Owner: "", Attacker: ""},
	}}
	in := mutationaudit.Input{Cases: []mutationaudit.Case{
		{PrivateMarkers: []string{mutationAuditMarker}},
		{PrivateMarkers: []string{other}, PlantedValue: mutationAuditPlanted},
		{PrivateMarkers: []string{"[redacted]"}},
	}}
	redactMutationAuditMarkers(&rep, in)
	seen := map[string]bool{}
	for _, r := range rep.Rows {
		joined := strings.ToLower(r.ID + " " + r.Path + " " + r.Owner + " " + r.Attacker)
		for _, secret := range []string{mutationAuditMarker, other,
			mutationAuditPlanted, mutationAuditQuery, "[redacted]"} {
			if strings.Contains(joined, secret) {
				t.Errorf("row %d still carries %q: %+v", r.Index, secret, r)
			}
		}
		if r.ID == "" || seen[strings.ToLower(r.ID)] {
			t.Errorf("row %d id empty or duplicate: %q", r.Index, r.ID)
		}
		seen[strings.ToLower(r.ID)] = true
		if !strings.HasPrefix(r.Path, "/") || strings.ContainsAny(r.Path, "?#") {
			t.Errorf("row %d path not scrubbed: %q", r.Index, r.Path)
		}
		if r.Owner == "" || r.Attacker == "" {
			t.Errorf("row %d label emptied: %+v", r.Index, r)
		}
	}
	// Escaped spellings redact too.
	rep2 := mutationaudit.Report{Rows: []mutationaudit.Row{
		{Index: 0, ID: "e1", Path: "/api/orders/42",
			Owner: "lane+b%2b%3cmarker%3e%269", Attacker: "lane b+&lt;marker&gt;&amp;9"},
	}}
	redactMutationAuditMarkers(&rep2, mutationaudit.Input{Cases: []mutationaudit.Case{
		{PrivateMarkers: []string{"lane b+<marker>&9"}},
	}})
	if strings.Contains(strings.ToLower(rep2.Rows[0].Owner), "%2b") ||
		strings.Contains(rep2.Rows[0].Attacker, "&lt;") {
		t.Errorf("escaped forms survived: %+v", rep2.Rows[0])
	}
	// No markers declared: rows pass through except the
	// path query/fragment scrub.
	rep3 := mutationaudit.Report{Rows: []mutationaudit.Row{
		{Index: 0, ID: "n1", Path: "/api/x?token=" + mutationAuditQuery,
			Owner: "alice", Attacker: "bob"},
	}}
	redactMutationAuditMarkers(&rep3, mutationaudit.Input{
		Cases: []mutationaudit.Case{{}}})
	if rep3.Rows[0].Path != "/api/x" || rep3.Rows[0].ID != "n1" {
		t.Errorf("no-marker row changed wrongly: %+v", rep3.Rows[0])
	}
}

// Wave 8 (same lane, 2027-01-01): percent-encoded
// cross-case marker in a path — the producer decodes
// labels per case, so another case's marker spelled
// with %2D must still not print.

func TestMutationAuditPercentEncodedCrossCaseMarker(t *testing.T) {
	other := "lane-b-other-marker-4c2"
	encoded := strings.ReplaceAll(mutationAuditMarker, "-", "%2D")
	content := fmt.Sprintf(`{"cases":[`+
		`{"id":"case-a","kind":"verb_swap","path":"/api/a/1","owner":"alice","attacker":"bob",`+
		`"baseline_method":"GET","mutated_method":"PUT","private_markers":["%s"],`+
		`"baseline_response":{"status":403,"body":"x"},`+
		`"mutated_response":{"status":200,"body":"%s"}},`+
		`{"id":"case-b","kind":"verb_swap","path":"/api/b/%s","owner":"carol","attacker":"dave",`+
		`"baseline_method":"GET","mutated_method":"PUT","private_markers":["%s"],`+
		`"baseline_response":{"status":403,"body":"x"},`+
		`"mutated_response":{"status":200,"body":"%s"}}]}`,
		mutationAuditMarker, mutationAuditMarker, encoded, other, other)
	path := writeMutationAuditRaw(t, content)
	for _, args := range [][]string{{path}, {"--json", path}} {
		code, out, errOut := runMutationAudit(args...)
		if code != 0 {
			t.Fatalf("%v: exit=%d stderr=%q", args, code, errOut)
		}
		if strings.Contains(strings.ToLower(out), strings.ToLower(encoded)) ||
			strings.Contains(strings.ToLower(out), mutationAuditMarker) {
			t.Errorf("%v: percent-encoded cross-case marker leaked:\n%s", args, out)
		}
	}
	_, jsonOut, _ := runMutationAudit("--json", path)
	if _, err := mutationAuditSummaryFromJSON([]byte(jsonOut)); err != nil {
		t.Errorf("report refused by conversion: %v", err)
	}
	// Double-encoded spelling in a direct redactor row.
	double := strings.ReplaceAll(encoded, "%", "%25")
	rep := mutationaudit.Report{Rows: []mutationaudit.Row{
		{Index: 0, ID: "d1", Path: "/api/b/" + double, Owner: "carol", Attacker: "dave"},
	}}
	redactMutationAuditMarkers(&rep, mutationaudit.Input{Cases: []mutationaudit.Case{
		{PrivateMarkers: []string{mutationAuditMarker}},
	}})
	if strings.Contains(strings.ToLower(rep.Rows[0].Path), "%252d") ||
		!strings.HasPrefix(rep.Rows[0].Path, "/") {
		t.Errorf("double-encoded marker survived: %q", rep.Rows[0].Path)
	}
}

// Wave 9 (same lane, 2027-01-01): corrupted-input
// sweep over the bundled example, row-order pinning,
// and menu line-bound behaviour for [16].

func TestMutationAuditCorruptedInputSweep(t *testing.T) {
	raw, err := os.ReadFile("../../../examples/mutation-audit.json")
	if err != nil {
		t.Fatal(err)
	}
	seed := uint32(20270101)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "corrupt.json")
	for i := 0; i < 300; i++ {
		buf := append([]byte{}, raw...)
		switch next(3) {
		case 0: // truncate
			buf = buf[:next(len(buf))]
		case 1: // flip bytes
			for j := 0; j < 8; j++ {
				buf[next(len(buf))] = byte(next(256))
			}
		case 2: // duplicate a slice
			at := next(len(buf) - 32)
			buf = append(buf[:at], append(buf[at:at+32], buf[at:]...)...)
		}
		if err := os.WriteFile(path, buf, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runMutationAudit("--json", path)
		if code < 0 || code > 2 {
			t.Fatalf("iter %d: exit %d outside 0..2", i, code)
		}
		if strings.Contains(out+errOut, "CANARY-OWNER-7f3a9c1e") {
			t.Fatalf("iter %d: marker leaked (exit=%d)", i, code)
		}
		if code == 2 && out != "" {
			t.Fatalf("iter %d: refusal printed a report", i)
		}
		if code == 0 {
			if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
				t.Fatalf("iter %d: accepted input produced unconvertible report: %v", i, err)
			}
		}
	}
}

func TestMutationAuditRowOrderPreserved(t *testing.T) {
	// Rows stay in recorded order, never sorted by id or
	// verdict, in text and JSON.
	strip := func(kind, id string) string {
		one := mutationAuditCaseJSON(kind)
		one = strings.Replace(one, `"id":"c-`+kind+`"`, `"id":"`+id+`"`, 1)
		return strings.TrimSuffix(strings.TrimPrefix(one, `{"cases":[`), `]}`)
	}
	content := `{"cases":[` + strip("inconclusive", "z-last") + "," +
		strip("confirmed", "a-first") + "," + strip("enforced", "m-mid") + `]}`
	path := writeMutationAuditRaw(t, content)
	code, out, _ := runMutationAudit("--json", path)
	if code != 0 {
		t.Fatalf("exit=%d", code)
	}
	zi, ai, mi := strings.Index(out, "z-last"),
		strings.Index(out, "a-first"), strings.Index(out, "m-mid")
	if !(zi >= 0 && zi < ai && ai < mi) {
		t.Errorf("JSON row order changed: z=%d a=%d m=%d", zi, ai, mi)
	}
	_, out, _ = runMutationAudit(path)
	zi, ai, mi = strings.Index(out, "z-last"),
		strings.Index(out, "a-first"), strings.Index(out, "m-mid")
	if !(zi >= 0 && zi < ai && ai < mi) {
		t.Errorf("text row order changed: z=%d a=%d m=%d", zi, ai, mi)
	}
	// already_accessible never counts toward the
	// confirmed gate.
	already := writeMutationAuditCases(t, "already_accessible")
	if code, _, _ := runMutationAudit("--max-confirmed=0",
		"--fail-on-confirmed", already); code != 0 {
		t.Errorf("already_accessible tripped confirmed gate exit=%d", code)
	}
}

func TestMenu16OverlongPathLine(t *testing.T) {
	// A path line past the menu bound is truncated, not
	// hung on, and routes to a clean refusal.
	long := strings.Repeat("a", 20000)
	code, out, errOut := runMenuTimeout(t, "16\n"+long+"\n")
	if code != 2 {
		t.Errorf("[16] overlong path exit=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Mutation audit cases file: ") {
		t.Errorf("[16] prompt missing:\n%s", out[:min(400, len(out))])
	}
}

// Wave 10 (same lane, 2027-01-01): no --out on
// mutation-audit itself, and all three audit sections
// together in client-report order.

func TestMutationAuditNoOutFlag(t *testing.T) {
	path := writeMutationAuditCases(t, "enforced")
	for _, args := range [][]string{
		{"--out", "report.json", path},
		{"--out=report.json", path},
		{"--format", "json", path},
		{"--format=json", path},
	} {
		code, out, errOut := runMutationAudit(args...)
		if code != 2 || out != "" ||
			!strings.Contains(errOut, "usage: b0la-hunt3r mutation-audit") {
			t.Errorf("%v: exit=%d out=%q err=%q", args, code, out, errOut)
		}
	}
}

func TestClientReportAllAuditSectionsTogether(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, args ...string) string {
		code, out, errOut := runCLI(args...)
		if code != 0 && code != 1 {
			t.Fatalf("%v exit=%d stderr=%s", args, code, errOut)
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	fpPath := write("fp.json", "fp-triage", "--json",
		"../../../examples/fp-triage.json")
	naPath := write("na.json", "norm-audit", "--json",
		"../../../examples/norm-audit.json")
	maPath := write("ma.json", "mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--fp-triage", fpPath, "--norm-audit", naPath,
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		fpIdx := strings.Index(out, "fp-triage")
		naIdx := strings.Index(out, "Normalisation audit (norm-audit)")
		maIdx := strings.Index(out, "Mutation audit (mutation-audit)")
		if fpIdx < 0 || naIdx < fpIdx || maIdx < naIdx {
			t.Errorf("%s: sections missing/out of order fp=%d na=%d ma=%d",
				format, fpIdx, naIdx, maIdx)
		}
		for _, secret := range []string{
			"alice-private-note-xyz", "CANARY-OWNER-7f3a9c1e"} {
			if strings.Contains(out, secret) {
				t.Errorf("%s: %q leaked", format, secret)
			}
		}
	}
}

// Wave 11 (same lane, 2027-01-01): fuzz targets for
// the argument parser and the cases-file input. Seed
// corpus runs as unit tests; bounded fuzzing must
// never panic, leak the marker, or print a report on
// refusal.

func FuzzMutationAuditArgs(f *testing.F) {
	f.Add("--json ../../../examples/mutation-audit.json")
	f.Add("--fail-on-confirmed --max-confirmed=0 x.json")
	f.Add("--max-confirmed")
	f.Add("--bogus=" + mutationAuditMarker)
	f.Add("")
	f.Fuzz(func(t *testing.T, line string) {
		code, out, errOut := runMutationAudit(strings.Fields(line)...)
		if code < 0 || code > 2 {
			t.Fatalf("args %q: exit %d outside 0..2", line, code)
		}
		if strings.Contains(out+errOut, mutationAuditMarker) ||
			strings.Contains(out+errOut, "CANARY-OWNER-7f3a9c1e") {
			t.Fatalf("args %q: marker leaked", line)
		}
		if code == 2 && out != "" {
			t.Fatalf("args %q: refusal printed a report", line)
		}
	})
}

func FuzzMutationAuditInput(f *testing.F) {
	f.Add([]byte(mutationAuditCaseJSON("confirmed")))
	f.Add([]byte(`{"cases":[]}`))
	f.Add([]byte(mutationAuditMarker))
	f.Fuzz(func(t *testing.T, raw []byte) {
		path := filepath.Join(t.TempDir(), "cases.json")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runMutationAudit("--json", path)
		if code < 0 || code > 2 {
			t.Fatalf("exit %d outside 0..2", code)
		}
		if strings.Contains(out+errOut, mutationAuditMarker) ||
			strings.Contains(out+errOut, mutationAuditQuery) {
			t.Fatalf("marker/query leaked (exit=%d)", code)
		}
		if code == 2 && out != "" {
			t.Fatalf("refusal printed a report")
		}
		if code == 0 {
			if _, err := mutationAuditSummaryFromJSON([]byte(out)); err != nil {
				t.Fatalf("accepted input, unconvertible report: %v", err)
			}
		}
	})
}

// Wave 12 (same lane, 2027-01-01): hand-edited
// confirmed-row labels with HTML/markdown metachars
// must never render raw in either client-report format.

func TestClientReportMutationAuditLabelEscaping(t *testing.T) {
	dir := t.TempDir()
	_, maJSON, _ := runCLI("mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	edited := strings.Replace(maJSON, `"owner": "alice"`,
		`"owner": "a&b\"<c> [x](y)"`, 1)
	if edited == maJSON {
		t.Fatal("edit did not apply")
	}
	maPath := filepath.Join(dir, "edited.json")
	if err := os.WriteFile(maPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			// Fail-closed refusal is also acceptable.
			continue
		}
		if strings.Contains(out, `a&b"<c>`) {
			t.Errorf("%s rendered owner label raw:\n%s", format, out)
		}
		if strings.Contains(errOut, "CANARY-OWNER-7f3a9c1e") {
			t.Errorf("%s echoed marker on stderr", format)
		}
	}
}
