package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lane B 2026-12-31: norm-audit (CLI 205) integration
// tests — flags, gates, exit codes, duplicate/= forms,
// missing files, marker non-leak, colour output, and the
// client-report --norm-audit wiring end to end.

const normAuditMarker = "lane-b-private-marker-9f3"

func normAuditCaseJSON(kind string) string {
	owner := `{"note":"` + normAuditMarker + `","csrfToken":"a1","viewer":"alice"}`
	repeats := `,"owner_repeats":[{"status":200,"body":"{\"note\":\"` + normAuditMarker + `\",\"csrfToken\":\"a2\",\"viewer\":\"alice\"}"},{"status":200,"body":"{\"note\":\"` + normAuditMarker + `\",\"csrfToken\":\"a3\",\"viewer\":\"alice\"}"}]`
	attacker := `{"note":"` + normAuditMarker + `","csrfToken":"b1","viewer":"bob"}`
	extra := ""
	switch kind {
	case "dangerous":
		extra = `,"ignore_paths":["$.note"]`
		attacker = `{"note":"redacted","csrfToken":"b1","viewer":"bob"}`
	case "risky":
		extra = `,"ignore_paths":["$.banner"]`
		owner = `{"note":"` + normAuditMarker + `","banner":"sale-a"}`
		attacker = `{"note":"` + normAuditMarker + `","banner":"sale-b"}`
		repeats = ""
	case "unexplained":
		owner = `{"note":"` + normAuditMarker + `","total":10}`
		attacker = `{"note":"` + normAuditMarker + `","total":99}`
		repeats = ""
	case "inconclusive":
		attacker = `<html>login</html>`
		repeats = ""
	case "safe":
	default:
		panic(kind)
	}
	esc := func(s string) string {
		raw, _ := json.Marshal(s)
		return string(raw)
	}
	return fmt.Sprintf(`{"cases":[{"id":"c-%s","method":"GET","path":"/orders/101?token=%s",`+
		`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
		`"private_markers":["%s"]%s,`+
		`"owner_response":{"status":200,"body":%s}%s,`+
		`"attacker_response":{"status":200,"body":%s}}]}`,
		kind, "query-secret-7d1", normAuditMarker, extra, esc(owner), repeats, esc(attacker))
}

func writeNormAuditCases(t *testing.T, kind string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(path, []byte(normAuditCaseJSON(kind)), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runNormAudit(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := cmdNormAudit(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestNormAuditExampleTextAndJSON(t *testing.T) {
	example := "../../../examples/norm-audit.json"
	code, out, errOut := runNormAudit(example)
	if code != 0 || errOut != "" {
		t.Fatalf("exit=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{
		"B0LA-HUNT3R normalisation audit (norm-audit)",
		"cases 5  dangerous 1  risky 1  safe 1  unexplained 1  inconclusive 1",
		"dangerous_normalisation dangerous GET /orders/102",
		"risky_normalisation risky GET /orders/103",
		"safe_normalisation safe GET /orders/101",
		"unexplained_difference unexplained GET /orders/104",
		"inconclusive inconclusive GET /orders/105",
		"gate: PASS",
		"similarity after normalisation never confirms a leak",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "alice-private-note-xyz") {
		t.Errorf("private marker leaked into text output:\n%s", out)
	}

	code, out, errOut = runNormAudit("--json", example)
	if code != 0 || errOut != "" {
		t.Fatalf("json exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "\033[") {
		t.Errorf("JSON output carries ANSI colour:\n%q", out)
	}
	if strings.Contains(out, "alice-private-note-xyz") {
		t.Errorf("private marker leaked into JSON output:\n%s", out)
	}
	var rep struct {
		Total        int `json:"total_cases"`
		Dangerous    int `json:"dangerous_normalisation"`
		Risky        int `json:"risky_normalisation"`
		Safe         int `json:"safe_normalisation"`
		Unexplained  int `json:"unexplained_difference"`
		Inconclusive int `json:"inconclusive"`
		Gate         struct {
			Tripped bool     `json:"tripped"`
			Reasons []string `json:"reasons"`
		} `json:"gate"`
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("JSON output does not parse: %v\n%s", err, out)
	}
	if rep.Total != 5 || rep.Dangerous != 1 || rep.Risky != 1 || rep.Safe != 1 ||
		rep.Unexplained != 1 || rep.Inconclusive != 1 || rep.Gate.Tripped || len(rep.Gate.Reasons) != 0 {
		t.Errorf("JSON counts/gate wrong: %+v", rep)
	}
	// The JSON the CLI emits must be exactly what
	// client-report accepts (strict ParseReport recount).
	if _, err := normAuditSummaryFromJSON([]byte(out)); err != nil {
		t.Errorf("CLI JSON refused by client-report conversion: %v", err)
	}
}

func TestNormAuditVerdictsAndNoMarkerLeak(t *testing.T) {
	for _, kind := range []string{"safe", "dangerous", "risky", "unexplained", "inconclusive"} {
		path := writeNormAuditCases(t, kind)
		for _, args := range [][]string{{path}, {"--json", path}} {
			code, out, errOut := runNormAudit(args...)
			if code != 0 {
				t.Errorf("%s %v: exit=%d stderr=%q", kind, args, code, errOut)
			}
			// Marker is in the bodies, the declared markers
			// and the recorded path query: none may surface.
			if strings.Contains(out+errOut, normAuditMarker) ||
				strings.Contains(out+errOut, "query-secret-7d1") {
				t.Errorf("%s %v: marker/query secret leaked:\n%s%s", kind, args, out, errOut)
			}
		}
		code, out, _ := runNormAudit(path)
		verdict := map[string]string{
			"safe": "safe_normalisation", "dangerous": "dangerous_normalisation",
			"risky": "risky_normalisation", "unexplained": "unexplained_difference",
			"inconclusive": "inconclusive",
		}[kind]
		if code != 0 || !strings.Contains(out, verdict+" c-"+kind+" GET /orders/101 ") {
			t.Errorf("%s: verdict line wrong (exit=%d):\n%s", kind, code, out)
		}
	}
}

func TestNormAuditGatesExitCodes(t *testing.T) {
	dangerous := writeNormAuditCases(t, "dangerous")
	risky := writeNormAuditCases(t, "risky")
	unexplained := writeNormAuditCases(t, "unexplained")
	safe := writeNormAuditCases(t, "safe")
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"dangerous no gate", []string{dangerous}, 0},
		{"fail-on-dangerous trips", []string{"--fail-on-dangerous", dangerous}, 1},
		{"fail-on-dangerous clean", []string{"--fail-on-dangerous", safe}, 0},
		{"fail-on-risky trips", []string{"--fail-on-risky", risky}, 1},
		{"fail-on-risky ignores dangerous", []string{"--fail-on-risky", dangerous}, 0},
		{"fail-on-unexplained trips", []string{"--fail-on-unexplained", unexplained}, 1},
		{"fail-on-unexplained ignores risky", []string{"--fail-on-unexplained", risky}, 0},
		{"max-dangerous 0 trips", []string{"--max-dangerous", "0", dangerous}, 1},
		{"max-dangerous=0 trips", []string{"--max-dangerous=0", dangerous}, 1},
		{"max-dangerous 1 at bound passes", []string{"--max-dangerous", "1", dangerous}, 0},
		{"max-dangerous=1 at bound passes", []string{"--max-dangerous=1", dangerous}, 0},
		{"max-dangerous large passes", []string{"--max-dangerous=10000", dangerous}, 0},
		{"all gates safe", []string{"--fail-on-dangerous", "--fail-on-risky",
			"--fail-on-unexplained", "--max-dangerous", "0", safe}, 0},
		{"flags after positional", []string{dangerous, "--fail-on-dangerous"}, 1},
		{"positional between flags", []string{"--json", dangerous, "--fail-on-dangerous"}, 1},
	}
	for _, tc := range cases {
		code, out, errOut := runNormAudit(tc.args...)
		if code != tc.want {
			t.Errorf("%s: exit=%d want %d stderr=%q", tc.name, code, tc.want, errOut)
		}
		if out == "" {
			t.Errorf("%s: gate outcome must still print the report", tc.name)
		}
		if strings.Contains(out+errOut, normAuditMarker) {
			t.Errorf("%s: marker leaked", tc.name)
		}
	}

	// Combined gates on the bundled sample: every reason,
	// sorted, in JSON; exit 1; gate line in text.
	example := "../../../examples/norm-audit.json"
	gates := []string{"--fail-on-dangerous", "--fail-on-risky",
		"--fail-on-unexplained", "--max-dangerous=0"}
	code, out, _ := runNormAudit(append([]string{"--json"}, append(gates, example)...)...)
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
		"dangerous_normalisation 1 exceeds max 0",
		"dangerous_normalisation present",
		"risky_normalisation present",
		"unexplained_difference present",
	}
	if !rep.Gate.Tripped || strings.Join(rep.Gate.Reasons, "|") != strings.Join(wantReasons, "|") {
		t.Errorf("gate reasons = %v, want %v", rep.Gate.Reasons, wantReasons)
	}
	code, out, _ = runNormAudit(append(gates, example)...)
	if code != 1 || !strings.Contains(out, "gate: TRIPPED — ") ||
		!strings.Contains(out, "dangerous_normalisation present") {
		t.Errorf("text gate line wrong exit=%d:\n%s", code, out)
	}
}

func TestNormAuditFlagParsingRefusals(t *testing.T) {
	path := writeNormAuditCases(t, "safe")
	bad := map[string][]string{
		"no args":                 {},
		"only flags":              {"--json"},
		"two positionals":         {path, path},
		"unknown flag":            {"--nope", path},
		"unknown glued":           {"--nope=" + normAuditMarker, path},
		"single dash":             {"-", path},
		"double dash terminator":  {"--", path},
		"bool glued true":         {"--json=true", path},
		"bool glued empty":        {"--fail-on-dangerous=", path},
		"dup json":                {"--json", "--json", path},
		"dup fail-on-dangerous":   {"--fail-on-dangerous", "--fail-on-dangerous", path},
		"dup fail-on-risky":       {"--fail-on-risky", "--fail-on-risky", path},
		"dup fail-on-unexplained": {"--fail-on-unexplained", "--fail-on-unexplained", path},
		"dup max spaced":          {"--max-dangerous", "1", "--max-dangerous", "2", path},
		"dup max glued":           {"--max-dangerous=1", "--max-dangerous=2", path},
		"dup max mixed":           {"--max-dangerous", "1", "--max-dangerous=2", path},
		"dup max mixed reverse":   {"--max-dangerous=1", "--max-dangerous", "2", path},
		"max missing value":       {path, "--max-dangerous"},
		"max glued empty":         {"--max-dangerous=", path},
		"max negative":            {"--max-dangerous", "-1", path},
		"max glued negative":      {"--max-dangerous=-1", path},
		"max float":               {"--max-dangerous=1.5", path},
		"max hex":                 {"--max-dangerous=0x1", path},
		"max word":                {"--max-dangerous", "one", path},
		"max overflow":            {"--max-dangerous=99999999999999999999999", path},
		"max swallows flag":       {"--max-dangerous", "--json", path},
		"empty positional":        {""},
	}
	for name, args := range bad {
		code, out, errOut := runNormAudit(args...)
		if code != 2 {
			t.Errorf("%s: exit=%d want 2 (out=%q err=%q)", name, code, out, errOut)
		}
		if out != "" {
			t.Errorf("%s: refusal printed a report:\n%s", name, out)
		}
		if !strings.Contains(errOut, "usage: b0la-hunt3r norm-audit") &&
			!strings.Contains(errOut, "ERROR:") {
			t.Errorf("%s: stderr lacks usage/error: %q", name, errOut)
		}
		if strings.Contains(out+errOut, normAuditMarker) {
			t.Errorf("%s: marker echoed in refusal", name)
		}
		if strings.Contains(errOut, "\033[") {
			t.Errorf("%s: refusal carries ANSI colour: %q", name, errOut)
		}
	}
}

func TestNormAuditMissingAndInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, normAuditMarker+"-missing.json")
	code, out, errOut := runNormAudit(missing)
	if code != 2 || out != "" {
		t.Fatalf("missing file exit=%d out=%q", code, out)
	}
	if strings.Contains(errOut, normAuditMarker) || strings.Contains(errOut, missing) {
		t.Errorf("missing-file error echoes the path/marker: %q", errOut)
	}
	if !strings.Contains(errOut, "cannot read cases") {
		t.Errorf("missing-file error unhelpful: %q", errOut)
	}

	// A directory is not a cases file.
	if code, out, _ := runNormAudit(dir); code != 2 || out != "" {
		t.Errorf("directory exit=%d out=%q, want 2/empty", code, out)
	}

	invalid := map[string]string{
		"empty":          "",
		"not json":       normAuditMarker,
		"empty cases":    `{"cases":[]}`,
		"duplicate keys": `{"cases":[],"cases":[]}`,
		"unknown field":  `{"cases":[],"bogus":"` + normAuditMarker + `"}`,
		"case variant":   `{"Cases":[]}`,
		"trailing data":  normAuditCaseJSON("safe") + ` {"x":1}`,
		"marker in id": strings.Replace(normAuditCaseJSON("safe"),
			`"id":"c-safe"`, `"id":"`+normAuditMarker+`"`, 1),
	}
	for name, content := range invalid {
		path := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runNormAudit("--json", path)
		if code != 2 || out != "" {
			t.Errorf("%s: exit=%d out=%q, want 2/empty", name, code, out)
		}
		if strings.Contains(errOut, normAuditMarker) {
			t.Errorf("%s: error echoes marker: %q", name, errOut)
		}
	}
}

func TestNormAuditColourOutput(t *testing.T) {
	example := "../../../examples/norm-audit.json"
	_, out, _ := runNormAudit(example)
	for _, want := range []string{
		"\033[36m\033[1mB0LA-HUNT3R normalisation audit (norm-audit)\033[0m",
		"\033[31m\033[1mdangerous_normalisation ",
		"\033[33m\033[1mrisky_normalisation ",
		"\033[33m\033[1munexplained_difference ",
		"\033[33m\033[1minconclusive ",
		"\033[32m\033[1msafe_normalisation ",
		"\033[32m\033[1mgate: PASS\033[0m",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("colour output missing %q:\n%q", want, out)
		}
	}
	_, out, _ = runNormAudit("--fail-on-dangerous", example)
	if !strings.Contains(out, "\033[31m\033[1mgate: TRIPPED") {
		t.Errorf("tripped gate not red/bold:\n%q", out)
	}
	// Every coloured line resets; no colour bleeds into
	// the honesty notice.
	if strings.Contains(out, "\033[") && !strings.Contains(out, "\033[0m") {
		t.Errorf("colour without reset:\n%q", out)
	}
	notice := out[strings.Index(out, "Offline normalisation audit"):]
	if strings.Contains(notice, "\033[") {
		t.Errorf("notice carries colour:\n%q", notice)
	}
}

func TestClientReportNormAuditEndToEnd(t *testing.T) {
	dir := t.TempDir()
	naPath := filepath.Join(dir, "norm-audit.json")
	code, out, errOut := runCLI("norm-audit", "--json", "--fail-on-dangerous",
		"--max-dangerous=0", "../../../examples/norm-audit.json")
	if code != 1 {
		t.Fatalf("norm-audit gated exit=%d stderr=%s", code, errOut)
	}
	if err := os.WriteFile(naPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	pack := "../../../examples/client-report-sample-pack.json"
	for _, tc := range []struct{ format, heading string }{
		{"md", "## Normalisation audit (norm-audit)"},
		{"html", `id="norm-audit-heading"`},
	} {
		code, out, errOut = runCLI("client-report", "--format", tc.format,
			"--norm-audit", naPath, pack)
		if code != 0 {
			t.Fatalf("client-report %s exit=%d stderr=%s", tc.format, code, errOut)
		}
		for _, want := range []string{
			tc.heading,
			"Cases: 5; dangerous: 1; risky: 1; safe: 1; unexplained: 1; inconclusive: 1",
			"dangerous_normalisation present",
			"#1 GET /orders/102 owner alice attacker bob dangerous paths $.note",
			"similarity after normalisation never confirms a leak",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("client-report %s missing %q:\n%s", tc.format, want, out)
			}
		}
		if strings.Contains(out, "alice-private-note-xyz") {
			t.Errorf("client-report %s leaked marker", tc.format)
		}
	}
	// Glued = form works too.
	if code, out, errOut := runCLI("client-report", "--norm-audit="+naPath, pack); code != 0 ||
		!strings.Contains(out, "Normalisation audit (norm-audit)") {
		t.Errorf("glued --norm-audit= exit=%d stderr=%s", code, errOut)
	}
}

func TestClientReportNormAuditRefusals(t *testing.T) {
	dir := t.TempDir()
	pack := "../../../examples/client-report-sample-pack.json"
	_, naJSON, _ := runCLI("norm-audit", "--json", "--fail-on-dangerous",
		"../../../examples/norm-audit.json")
	naPath := filepath.Join(dir, "norm-audit.json")
	if err := os.WriteFile(naPath, []byte(naJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	edited := func(name, from, to string) string {
		path := filepath.Join(dir, name)
		content := strings.Replace(naJSON, from, to, 1)
		if content == naJSON {
			t.Fatalf("edit %s did not apply (%q not found)", name, from)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	bad := map[string][]string{
		"duplicate flag":       {"--norm-audit", naPath, "--norm-audit", naPath, pack},
		"duplicate glued":      {"--norm-audit=" + naPath, "--norm-audit", naPath, pack},
		"empty glued":          {"--norm-audit=", pack},
		"flag-like value":      {"--norm-audit", "--format", "md", pack},
		"missing value":        {pack, "--norm-audit"},
		"missing file":         {"--norm-audit", filepath.Join(dir, normAuditMarker+".json"), pack},
		"counts hand-edited":   {"--norm-audit", edited("counts.json", `"dangerous_normalisation": 1`, `"dangerous_normalisation": 0`), pack},
		"notice hand-edited":   {"--norm-audit", edited("notice.json", "never confirms a leak", "confirms a leak"), pack},
		"gate reason invented": {"--norm-audit", edited("reason.json", "dangerous_normalisation present", "confirmed leak present"), pack},
		"gate reason contradicts": {"--norm-audit", edited("contra.json",
			"dangerous_normalisation present", "dangerous_normalisation 9 exceeds max 0"), pack},
		"cases file not report": {"--norm-audit", "../../../examples/norm-audit.json", pack},
	}
	for name, args := range bad {
		code, out, errOut := runCLI(append([]string{"client-report"}, args...)...)
		if code == 0 {
			t.Errorf("%s: accepted, want refusal:\n%s", name, out)
		}
		if strings.Contains(out+errOut, normAuditMarker) {
			t.Errorf("%s: marker echoed", name)
		}
	}
}

func TestClientReportNormAuditDangerousCap(t *testing.T) {
	// 60 dangerous cases: conversion lists 50 rows and the
	// section must say it is showing a subset.
	var cases []string
	for i := 0; i < 60; i++ {
		one := normAuditCaseJSON("dangerous")
		one = strings.Replace(one, `"id":"c-dangerous"`, fmt.Sprintf(`"id":"c-%d"`, i), 1)
		// Strip the outer {"cases":[ ... ]} wrapper.
		one = strings.TrimSuffix(strings.TrimPrefix(one, `{"cases":[`), `]}`)
		cases = append(cases, one)
	}
	dir := t.TempDir()
	casesPath := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(casesPath,
		[]byte(`{"cases":[`+strings.Join(cases, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("norm-audit", "--json", casesPath)
	if code != 0 {
		t.Fatalf("norm-audit exit=%d stderr=%s", code, errOut)
	}
	naPath := filepath.Join(dir, "norm-audit.json")
	if err := os.WriteFile(naPath, []byte(out), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut = runCLI("client-report", "--format", format,
			"--norm-audit", naPath, "../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("client-report %s exit=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "Dangerous rows (showing 50 of 60)") {
			t.Errorf("client-report %s missing subset note", format)
		}
		if n := strings.Count(out, "dangerous paths $.note"); n != 50 {
			t.Errorf("client-report %s lists %d dangerous rows, want 50", format, n)
		}
		if strings.Contains(out, normAuditMarker) {
			t.Errorf("client-report %s leaked marker", format)
		}
	}
}

// Wave 2 (same lane, 2026-12-31): marker-as-JSON-key
// leak, dispatch, --out, per-verdict client-report
// round trips, oversized/whitespace inputs, symlinks,
// and hand-edited report label escaping.

func TestNormAuditMarkerAsJSONKeyRedacted(t *testing.T) {
	// The private marker as a JSON *key* name: declared
	// labels/paths refuse the marker, but a body key is
	// not a label, and the dangerous path built from it
	// ($.<marker>) printed the marker verbatim in text,
	// JSON and the client-report dangerous line.
	mk := func(extra string) string {
		body := func(note, key string) string {
			raw, _ := json.Marshal(map[string]string{"note": note, normAuditMarker: key})
			esc, _ := json.Marshal(string(raw))
			return string(esc)
		}
		return fmt.Sprintf(`{"cases":[{"id":"k1","method":"GET","path":"/orders/1",`+
			`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
			`"private_markers":["%s"]%s,`+
			`"owner_response":{"status":200,"body":%s},`+
			`"attacker_response":{"status":200,"body":%s}}]}`,
			normAuditMarker, extra, body(normAuditMarker, normAuditMarker), body("x", "y"))
	}
	repeat := func(key string) string {
		raw, _ := json.Marshal(map[string]string{"note": normAuditMarker, normAuditMarker: key})
		esc, _ := json.Marshal(string(raw))
		return fmt.Sprintf(`{"status":200,"body":%s}`, esc)
	}
	variants := map[string]string{
		"broad ignore":  mk(`,"ignore_paths":["$.*"]`),
		"learned":       mk(fmt.Sprintf(`,"owner_repeats":[%s,%s]`, repeat("other1"), repeat("other2"))),
		"uppercase key": strings.ReplaceAll(mk(`,"ignore_paths":["$.*"]`), normAuditMarker, strings.ToUpper(normAuditMarker)),
	}
	// Uppercase variant also uppercases the declared
	// marker itself, so it is the same leak in caps.
	for name, content := range variants {
		dir := t.TempDir()
		path := filepath.Join(dir, "cases.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{path}, {"--json", path}} {
			code, out, errOut := runNormAudit(args...)
			if code != 0 {
				t.Fatalf("%s %v: exit=%d stderr=%q", name, args, code, errOut)
			}
			if strings.Contains(strings.ToLower(out+errOut), normAuditMarker) {
				t.Errorf("%s %v: marker leaked:\n%s", name, args, out)
			}
			if !strings.Contains(out, "dangerous") {
				t.Errorf("%s %v: dangerous verdict lost:\n%s", name, args, out)
			}
		}
		// And through client-report.
		_, naJSON, _ := runNormAudit("--json", path)
		naPath := filepath.Join(dir, "na.json")
		if err := os.WriteFile(naPath, []byte(naJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, format := range []string{"md", "html"} {
			code, out, errOut := runCLI("client-report", "--format", format,
				"--norm-audit", naPath, "../../../examples/client-report-sample-pack.json")
			if code != 0 {
				t.Fatalf("%s client-report %s exit=%d stderr=%s", name, format, code, errOut)
			}
			if strings.Contains(strings.ToLower(out), normAuditMarker) {
				t.Errorf("%s client-report %s leaked marker", name, format)
			}
		}
	}
}

func TestNormAuditDispatch(t *testing.T) {
	path := writeNormAuditCases(t, "dangerous")
	if code, out, _ := runCLI("norm-audit", "--fail-on-dangerous", path); code != 1 ||
		!strings.Contains(out, "gate: TRIPPED") {
		t.Errorf("dispatch gated exit=%d:\n%s", code, out)
	}
	if code, _, errOut := runCLI("norm-audit", "--bogus", path); code != 2 ||
		!strings.Contains(errOut, "usage: b0la-hunt3r norm-audit") {
		t.Errorf("dispatch usage exit=%d stderr=%q", code, errOut)
	}
}

func TestClientReportNormAuditOutFile(t *testing.T) {
	dir := t.TempDir()
	_, naJSON, _ := runCLI("norm-audit", "--json", "../../../examples/norm-audit.json")
	naPath := filepath.Join(dir, "na.json")
	if err := os.WriteFile(naPath, []byte(naJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(dir, "report.html")
	code, out, errOut := runCLI("client-report", "--format", "html",
		"--norm-audit", naPath, "--out", outPath,
		"../../../examples/client-report-sample-pack.json")
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "client report written") {
		t.Errorf("stdout confirmation missing: %q", out)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `id="norm-audit-heading"`) ||
		strings.Contains(string(raw), "alice-private-note-xyz") {
		t.Errorf("written report wrong or leaking:\n%s", raw)
	}
}

func TestNormAuditEachVerdictClientReport(t *testing.T) {
	for _, kind := range []string{"safe", "dangerous", "risky", "unexplained", "inconclusive"} {
		dir := t.TempDir()
		code, naJSON, errOut := runNormAudit("--json", writeNormAuditCases(t, kind))
		if code != 0 {
			t.Fatalf("%s: exit=%d stderr=%q", kind, code, errOut)
		}
		naPath := filepath.Join(dir, "na.json")
		if err := os.WriteFile(naPath, []byte(naJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut2 := runCLI("client-report", "--norm-audit", naPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s client-report exit=%d stderr=%s", kind, code, errOut2)
		}
		counts := map[string]string{
			"safe":         "Cases: 1; dangerous: 0; risky: 0; safe: 1; unexplained: 0; inconclusive: 0",
			"dangerous":    "Cases: 1; dangerous: 1; risky: 0; safe: 0; unexplained: 0; inconclusive: 0",
			"risky":        "Cases: 1; dangerous: 0; risky: 1; safe: 0; unexplained: 0; inconclusive: 0",
			"unexplained":  "Cases: 1; dangerous: 0; risky: 0; safe: 0; unexplained: 1; inconclusive: 0",
			"inconclusive": "Cases: 1; dangerous: 0; risky: 0; safe: 0; unexplained: 0; inconclusive: 1",
		}[kind]
		if !strings.Contains(out, counts) {
			t.Errorf("%s: counts line missing %q", kind, counts)
		}
		if strings.Contains(out, normAuditMarker) {
			t.Errorf("%s: marker leaked into client report", kind)
		}
	}
}

func TestNormAuditInputShapes(t *testing.T) {
	dir := t.TempDir()
	// Whitespace-padded JSON is fine; a BOM is not JSON.
	padded := filepath.Join(dir, "padded.json")
	if err := os.WriteFile(padded,
		[]byte(" \r\n\t"+normAuditCaseJSON("safe")+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runNormAudit(padded); code != 0 {
		t.Errorf("padded JSON exit=%d stderr=%q", code, errOut)
	}
	bom := filepath.Join(dir, "bom.json")
	if err := os.WriteFile(bom,
		append([]byte{0xef, 0xbb, 0xbf}, normAuditCaseJSON("safe")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := runNormAudit(bom); code != 2 || out != "" {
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
	if code, out, _ := runNormAudit(big); code != 2 || out != "" {
		t.Errorf("oversized exit=%d out=%q, want 2/empty", code, out)
	}
	// A symlink to a real cases file works; a dangling
	// symlink is a clean refusal with no path echo.
	real := writeNormAuditCases(t, "safe")
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runNormAudit(link); code != 0 {
		t.Errorf("symlink exit=%d stderr=%q", code, errOut)
	}
	dangling := filepath.Join(dir, normAuditMarker+"-dangling.json")
	if err := os.Symlink(filepath.Join(dir, "gone.json"), dangling); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runNormAudit(dangling)
	if code != 2 || out != "" || strings.Contains(errOut, normAuditMarker) {
		t.Errorf("dangling symlink exit=%d out=%q err=%q", code, out, errOut)
	}
}

func TestClientReportNormAuditHandEditedLabels(t *testing.T) {
	// A hand-edited report whose dangerous row carries
	// markup in the owner label and a secret in the path
	// query: the client report must escape/redact both,
	// never print them raw.
	dir := t.TempDir()
	_, naJSON, _ := runCLI("norm-audit", "--json", "../../../examples/norm-audit.json")
	edited := strings.Replace(naJSON, `"owner": "alice"`,
		`"owner": "<script>alert(1)</script>"`, 1)
	edited = strings.Replace(edited, `"path": "/orders/102"`,
		`"path": "/orders/102?token=query-secret-7d1"`, 1)
	if edited == naJSON {
		t.Fatal("edits did not apply")
	}
	naPath := filepath.Join(dir, "edited.json")
	if err := os.WriteFile(naPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--norm-audit", naPath, "../../../examples/client-report-sample-pack.json")
		// Fail-closed either way: the strict report parser
		// may refuse the edited row outright, or the
		// report renders with both values escaped/redacted.
		// What must never happen is a raw leak.
		for _, leak := range []string{"<script>alert(1)</script>", "query-secret-7d1"} {
			if strings.Contains(out+errOut, leak) {
				t.Errorf("%s leaked hand-edited %q (exit=%d):\n%s", format, leak, code, out)
			}
		}
	}
}

// Wave 3 (same lane, 2026-12-31): redaction edge cases —
// a marker that is a substring of the fixed notice, a
// marker with regex metacharacters as a key name, a
// Unicode case-variant key, and the max-dangerous
// boundary at two dangerous cases.

func TestNormAuditMarkerRedactionEdges(t *testing.T) {
	mkCase := func(marker, key string) string {
		body := func(note, kv string) string {
			raw, _ := json.Marshal(map[string]string{"note": note, key: kv})
			esc, _ := json.Marshal(string(raw))
			return string(esc)
		}
		markerJSON, _ := json.Marshal(marker)
		return fmt.Sprintf(`{"cases":[{"id":"e1","method":"GET","path":"/orders/1",`+
			`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
			`"private_markers":[%s],"ignore_paths":["$.*"],`+
			`"owner_response":{"status":200,"body":%s},`+
			`"attacker_response":{"status":200,"body":%s}}]}`,
			markerJSON, body(marker, marker), body("x", "y"))
	}
	cases := []struct {
		name, marker, key string
		// noticeIntact: the fixed schema notice must
		// survive even when the marker is a substring of
		// it, or client-report would refuse a genuine
		// report.
		noticeIntact bool
	}{
		{"marker substring of notice", "normalisation", "normalisation", true},
		{"regex metachar marker key", "a+b*c?d(e)", "a+b*c?d(e)", false},
		{"unicode case variant key", "café-marker-1", "CAFÉ-MARKER-1", false},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		path := filepath.Join(dir, "cases.json")
		if err := os.WriteFile(path, []byte(mkCase(tc.marker, tc.key)), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runNormAudit("--json", path)
		if code != 0 {
			t.Fatalf("%s: exit=%d stderr=%q", tc.name, code, errOut)
		}
		var rep struct {
			Notice string `json:"notice"`
			Rows   []struct {
				DangerousPaths []string `json:"dangerous_paths"`
			} `json:"rows"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatalf("%s: JSON does not parse: %v", tc.name, err)
		}
		for _, p := range rep.Rows[0].DangerousPaths {
			if strings.Contains(strings.ToLower(p), strings.ToLower(tc.marker)) {
				t.Errorf("%s: dangerous path %q carries the marker", tc.name, p)
			}
		}
		if tc.noticeIntact && !strings.Contains(rep.Notice, "normalisation audit") {
			t.Errorf("%s: fixed notice was redacted: %q", tc.name, rep.Notice)
		}
		if _, err := normAuditSummaryFromJSON([]byte(out)); err != nil {
			t.Errorf("%s: genuine report refused by conversion: %v", tc.name, err)
		}
		if code, out, _ := runNormAudit(path); code != 0 ||
			strings.Contains(strings.ToLower(out), strings.ToLower(tc.key)) &&
				!tc.noticeIntact {
			t.Errorf("%s: text exit=%d or key leaked:\n%s", tc.name, code, out)
		}
	}
}

func TestNormAuditMaxDangerousBoundaryTwo(t *testing.T) {
	one := normAuditCaseJSON("dangerous")
	strip := func(s, id string) string {
		s = strings.Replace(s, `"id":"c-dangerous"`, `"id":"`+id+`"`, 1)
		return strings.TrimSuffix(strings.TrimPrefix(s, `{"cases":[`), `]}`)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "two.json")
	content := `{"cases":[` + strip(one, "d1") + "," + strip(one, "d2") + `]}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--max-dangerous=1", path}, 1},
		{[]string{"--max-dangerous=2", path}, 0},
		{[]string{"--max-dangerous", "2", "--json", path}, 0},
	} {
		code, out, errOut := runNormAudit(tc.args...)
		if code != tc.want {
			t.Errorf("%v: exit=%d want %d stderr=%q", tc.args, code, tc.want, errOut)
		}
		if tc.want == 1 && !strings.Contains(out, "dangerous_normalisation 2 exceeds max 1") {
			t.Errorf("%v: exceeds reason missing:\n%s", tc.args, out)
		}
	}
}

// Wave 4 (same lane, 2026-12-31): marker in a risky
// path, a Unicode-escaped marker key in the recorded
// body, overlapping markers, conversion-layer units,
// and fp-triage + norm-audit sections together.

func TestNormAuditMarkerInRiskyPathRedacted(t *testing.T) {
	// Ignore rule on the parent object: the differing
	// leaf under it is risky, and its path carries the
	// marker key name.
	body := func(note, kv string) string {
		raw, _ := json.Marshal(map[string]any{
			"note": note, "wrap": map[string]string{normAuditMarker: kv}})
		esc, _ := json.Marshal(string(raw))
		return string(esc)
	}
	content := fmt.Sprintf(`{"cases":[{"id":"r1","method":"GET","path":"/orders/1",`+
		`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
		`"private_markers":["%s"],"ignore_paths":["$.wrap"],`+
		`"owner_response":{"status":200,"body":%s},`+
		`"attacker_response":{"status":200,"body":%s}}]}`,
		normAuditMarker, body(normAuditMarker, "a"), body(normAuditMarker, "b"))
	dir := t.TempDir()
	path := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{path}, {"--json", path}} {
		code, out, errOut := runNormAudit(args...)
		if code != 0 {
			t.Fatalf("%v: exit=%d stderr=%q", args, code, errOut)
		}
		if !strings.Contains(out, "risky") {
			t.Errorf("%v: risky verdict missing:\n%s", args, out)
		}
		if strings.Contains(strings.ToLower(out), normAuditMarker) {
			t.Errorf("%v: marker leaked via risky path:\n%s", args, out)
		}
	}
}

func TestNormAuditUnicodeEscapedMarkerKey(t *testing.T) {
	// The recorded body spells the key with a JSON
	// \u escape; flattening decodes it, so redaction
	// must still catch the decoded path.
	escKey := `\u006cane-b-private-marker-9f3`
	body := func(note, kv string) string {
		inner := fmt.Sprintf(`{"note":%q,"%s":%q}`, note, escKey, kv)
		esc, _ := json.Marshal(inner)
		return string(esc)
	}
	content := fmt.Sprintf(`{"cases":[{"id":"u1","method":"get","path":"/orders/1",`+
		`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
		`"private_markers":["%s"],"ignore_paths":["$.*"],`+
		`"owner_response":{"status":200,"body":%s},`+
		`"attacker_response":{"status":200,"body":%s}}]}`,
		normAuditMarker, body(normAuditMarker, normAuditMarker), body("x", "y"))
	dir := t.TempDir()
	path := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runNormAudit(path)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(strings.ToLower(out), normAuditMarker) {
		t.Errorf("unicode-escaped marker key leaked:\n%s", out)
	}
	// Lowercase method is normalised in the row.
	if !strings.Contains(out, "dangerous_normalisation u1 GET /orders/1") {
		t.Errorf("method not normalised:\n%s", out)
	}
}

func TestNormAuditOverlappingMarkersRedacted(t *testing.T) {
	long, short := "marker-abcdef-123", "abcdef-123"
	body := func(note string) string {
		raw, _ := json.Marshal(map[string]string{
			"note": note, long: long, short: short})
		esc, _ := json.Marshal(string(raw))
		return string(esc)
	}
	content := fmt.Sprintf(`{"cases":[{"id":"o1","method":"GET","path":"/orders/1",`+
		`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
		`"private_markers":["%s","%s"],"ignore_paths":["$.*"],`+
		`"owner_response":{"status":200,"body":%s},`+
		`"attacker_response":{"status":200,"body":%s}}]}`,
		long, short, body(long), body("x"))
	dir := t.TempDir()
	path := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runNormAudit("--json", path)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, long) || strings.Contains(out, short) {
		t.Errorf("overlapping marker leaked:\n%s", out)
	}
	if _, err := normAuditSummaryFromJSON([]byte(out)); err != nil {
		t.Errorf("redacted report refused by conversion: %v", err)
	}
}

func TestNormAuditSummaryFromJSONUnits(t *testing.T) {
	_, naJSON, _ := runCLI("norm-audit", "--json", "--fail-on-dangerous",
		"../../../examples/norm-audit.json")
	sum, err := normAuditSummaryFromJSON([]byte(naJSON))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 5 || sum.Dangerous != 1 || sum.Risky != 1 || sum.Safe != 1 ||
		sum.Unexplained != 1 || sum.Inconclusive != 1 || !sum.GateTripped ||
		len(sum.GateReasons) != 1 || len(sum.DangerousLine) != 1 {
		t.Errorf("summary fields wrong: %+v", sum)
	}
	if sum.DangerousLine[0] !=
		"#1 GET /orders/102 owner alice attacker bob dangerous paths $.note" {
		t.Errorf("dangerous line wrong: %q", sum.DangerousLine[0])
	}
	for name, raw := range map[string]string{
		"empty": "", "null": "null", "array": "[]",
		"trailing": naJSON + " {}", "cases not report": normAuditCaseJSON("safe"),
	} {
		if _, err := normAuditSummaryFromJSON([]byte(raw)); err == nil {
			t.Errorf("%s: conversion accepted", name)
		} else if strings.Contains(err.Error(), normAuditMarker) {
			t.Errorf("%s: conversion error echoes marker: %v", name, err)
		}
	}
}

func TestClientReportFPTriageAndNormAuditTogether(t *testing.T) {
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
	fpPath := write("fp.json", "fp-triage", "--json", "../../../examples/fp-triage.json")
	naPath := write("na.json", "norm-audit", "--json", "../../../examples/norm-audit.json")
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--fp-triage", fpPath, "--norm-audit", naPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		fpIdx := strings.Index(out, "fp-triage")
		naIdx := strings.Index(out, "Normalisation audit (norm-audit)")
		if fpIdx < 0 || naIdx < 0 || naIdx < fpIdx {
			t.Errorf("%s: sections missing or out of order (fp=%d na=%d)", format, fpIdx, naIdx)
		}
	}
}

func TestNormAuditMarkerEqualsPlaceholder(t *testing.T) {
	// A marker that is (or contains) the redaction
	// placeholder must not survive inside it.
	for _, marker := range []string{"redacted", "[redacted]"} {
		body := func(note, kv string) string {
			raw, _ := json.Marshal(map[string]string{"note": note, marker: kv})
			esc, _ := json.Marshal(string(raw))
			return string(esc)
		}
		markerJSON, _ := json.Marshal(marker)
		content := fmt.Sprintf(`{"cases":[{"id":"p1","method":"GET","path":"/orders/1",`+
			`"owner":"alice","attacker":"bob","private_paths":["$.note"],`+
			`"private_markers":[%s],"ignore_paths":["$.*"],`+
			`"owner_response":{"status":200,"body":%s},`+
			`"attacker_response":{"status":200,"body":%s}}]}`,
			markerJSON, body(marker, marker), body("x", "y"))
		dir := t.TempDir()
		path := filepath.Join(dir, "cases.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runNormAudit("--json", path)
		if code != 0 {
			t.Fatalf("marker %q: exit=%d stderr=%q", marker, code, errOut)
		}
		var rep struct {
			Rows []struct {
				DangerousPaths []string `json:"dangerous_paths"`
			} `json:"rows"`
		}
		if err := json.Unmarshal([]byte(out), &rep); err != nil {
			t.Fatal(err)
		}
		for _, p := range rep.Rows[0].DangerousPaths {
			if strings.Contains(strings.ToLower(p), marker) {
				t.Errorf("marker %q survived in dangerous path %q", marker, p)
			}
		}
	}
}

// Wave 5 (same lane, 2026-12-31): deterministic
// property sweep over flag combinations and producer
// refusals surfacing as clean CLI exit 2.

func TestNormAuditFlagCombinationProperty(t *testing.T) {
	path := writeNormAuditCases(t, "dangerous")
	tokens := []string{
		"--json", "--fail-on-dangerous", "--fail-on-risky",
		"--fail-on-unexplained", "--max-dangerous=0",
		"--max-dangerous=1", "--max-dangerous", "0",
		"--bogus", "--json=true", "-", path, "",
	}
	// Fixed-seed LCG: reproducible combinations, no
	// reliance on test-order randomness.
	seed := uint32(20261231)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	for i := 0; i < 400; i++ {
		var args []string
		for j, n := 0, next(6); j < n; j++ {
			args = append(args, tokens[next(len(tokens))])
		}
		code, out, errOut := runNormAudit(args...)
		if code < 0 || code > 2 {
			t.Fatalf("args %q: exit %d outside 0..2", args, code)
		}
		if strings.Contains(strings.ToLower(out+errOut), normAuditMarker) {
			t.Fatalf("args %q: marker leaked (exit=%d):\n%s%s", args, code, out, errOut)
		}
		if code == 2 && out != "" {
			t.Fatalf("args %q: refusal printed a report:\n%s", args, out)
		}
		if code != 2 && !strings.Contains(out, "dangerous") {
			t.Fatalf("args %q: success without report:\n%s", args, out)
		}
	}
}

func TestNormAuditProducerRefusalsExit2(t *testing.T) {
	base := normAuditCaseJSON("safe")
	refusals := map[string]string{
		"owner equals attacker": strings.Replace(base,
			`"attacker":"bob"`, `"attacker":"alice"`, 1),
		"bad method": strings.Replace(base,
			`"method":"GET"`, `"method":"FETCH"`, 1),
		"status out of range": strings.Replace(base,
			`"owner_response":{"status":200`, `"owner_response":{"status":99`, 1),
		"no private declaration": strings.Replace(
			strings.Replace(base, `"private_paths":["$.note"],`, ``, 1),
			`"private_markers":["`+normAuditMarker+`"],`, ``, 1),
		"relative path": strings.Replace(base,
			`"path":"/orders/101?token=query-secret-7d1"`, `"path":"orders/101"`, 1),
	}
	// Duplicate case id across two cases.
	one := strings.TrimSuffix(strings.TrimPrefix(base, `{"cases":[`), `]}`)
	refusals["duplicate case id"] = `{"cases":[` + one + "," + one + `]}`
	for name, content := range refusals {
		if content == base {
			t.Fatalf("%s: edit did not apply", name)
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "cases.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runNormAudit("--json", path)
		if code != 2 || out != "" {
			t.Errorf("%s: exit=%d out=%q, want 2/empty", name, code, out)
		}
		if strings.Contains(errOut, normAuditMarker) ||
			strings.Contains(errOut, "query-secret-7d1") {
			t.Errorf("%s: refusal echoes marker/secret: %q", name, errOut)
		}
	}
}

func TestNormAuditTextDetailLines(t *testing.T) {
	// Stale ignore rules and risky paths surface in text;
	// JSON rows carry empty arrays, never null.
	content := strings.Replace(normAuditCaseJSON("risky"),
		`"ignore_paths":["$.banner"]`, `"ignore_paths":["$.banner","$.nope"]`, 1)
	dir := t.TempDir()
	path := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ := runNormAudit(path)
	if code != 0 || !strings.Contains(out, "risky paths: $.banner") ||
		!strings.Contains(out, "stale ignore rules: $.nope") {
		t.Errorf("text detail lines missing exit=%d:\n%s", code, out)
	}
	code, out, _ = runNormAudit("--json", writeNormAuditCases(t, "safe"))
	if code != 0 || strings.Contains(out, "null") {
		t.Errorf("JSON carries null exit=%d:\n%s", code, out)
	}
	if !strings.HasSuffix(out, "\n") {
		t.Errorf("JSON output lacks trailing newline")
	}
}

// Wave 6 (same lane, 2026-12-31): failing output writer,
// matrix-only client report with norm-audit, and a CLI
// benchmark for the sample.

type normAuditErrWriter struct{}

func (normAuditErrWriter) Write([]byte) (int, error) {
	return 0, fmt.Errorf("write failed")
}

func TestNormAuditFailingWriter(t *testing.T) {
	path := writeNormAuditCases(t, "safe")
	var errb bytes.Buffer
	code := cmdNormAudit([]string{"--json", path}, normAuditErrWriter{}, &errb)
	if code != 2 {
		t.Errorf("JSON failing writer exit=%d, want 2", code)
	}
	if strings.Contains(errb.String(), normAuditMarker) {
		t.Errorf("writer error echoes marker: %q", errb.String())
	}
}

func TestClientReportNormAuditMatrixOnly(t *testing.T) {
	dir := t.TempDir()
	_, naJSON, _ := runCLI("norm-audit", "--json", "../../../examples/norm-audit.json")
	naPath := filepath.Join(dir, "na.json")
	if err := os.WriteFile(naPath, []byte(naJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI("client-report",
		"--matrix", "../../../examples/client-report-sample-matrix.json",
		"--norm-audit", naPath)
	if code != 0 {
		t.Fatalf("matrix-only exit=%d stderr=%s", code, errOut)
	}
	if !strings.Contains(out, "Normalisation audit (norm-audit)") {
		t.Errorf("matrix-only report missing norm audit section:\n%s", out)
	}
}

func BenchmarkNormAuditCLIExample(b *testing.B) {
	var out, errb bytes.Buffer
	for i := 0; i < b.N; i++ {
		out.Reset()
		errb.Reset()
		if code := cmdNormAudit(
			[]string{"--json", "../../../examples/norm-audit.json"},
			&out, &errb); code != 0 {
			b.Fatalf("exit=%d stderr=%s", code, errb.String())
		}
	}
}

// Wave 7 (same lane, 2026-12-31): every gate-flag
// combination on the sample produces a report the
// client-report conversion and Build accept (the
// producer-only gate-reason check must never refuse a
// genuine reason), plus the case-count cap.

func TestNormAuditAllGateCombosConvert(t *testing.T) {
	flags := []string{"--fail-on-dangerous", "--fail-on-risky",
		"--fail-on-unexplained", "--max-dangerous=0", "--max-dangerous=1"}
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
		if mask&(1<<3) != 0 && mask&(1<<4) != 0 {
			continue
		}
		code, out, errOut := runNormAudit(
			append(append([]string{"--json"}, args...),
				"../../../examples/norm-audit.json")...)
		if code != 0 && code != 1 {
			t.Fatalf("mask %d args %v: exit=%d stderr=%q", mask, args, code, errOut)
		}
		sum, err := normAuditSummaryFromJSON([]byte(out))
		if err != nil {
			t.Fatalf("mask %d args %v: conversion refused genuine report: %v",
				mask, args, err)
		}
		naPath := filepath.Join(dir, "na.json")
		if err := os.WriteFile(naPath, []byte(out), 0o600); err != nil {
			t.Fatal(err)
		}
		code, report, errOut2 := runCLI("client-report", "--norm-audit", naPath,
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

func TestNormAuditCaseCountCap(t *testing.T) {
	one := strings.TrimSuffix(strings.TrimPrefix(
		normAuditCaseJSON("safe"), `{"cases":[`), `]}`)
	var b strings.Builder
	b.WriteString(`{"cases":[`)
	for i := 0; i < 10001; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strings.Replace(one, `"id":"c-safe"`,
			fmt.Sprintf(`"id":"c-%d"`, i), 1))
	}
	b.WriteString(`]}`)
	dir := t.TempDir()
	path := filepath.Join(dir, "many.json")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runNormAudit("--json", path)
	if code != 2 || out != "" {
		t.Errorf("10001 cases exit=%d out=%q, want 2/empty", code, out)
	}
	if strings.Contains(errOut, normAuditMarker) {
		t.Errorf("cap refusal echoes marker: %q", errOut)
	}
}

// Wave 10 (same lane, 2026-12-31): a marker declared in
// one case must not leak through another case's
// dangerous path.

func TestNormAuditCrossCaseMarkerRedacted(t *testing.T) {
	body := func(m map[string]string) string {
		raw, _ := json.Marshal(m)
		esc, _ := json.Marshal(string(raw))
		return string(esc)
	}
	// Case 1 declares the marker; case 2 does not declare
	// it but its recorded body carries it as a key name
	// under a broad ignore rule.
	content := fmt.Sprintf(`{"cases":[`+
		`{"id":"a1","method":"GET","path":"/a/1","owner":"alice","attacker":"bob",`+
		`"private_paths":["$.note"],"private_markers":["%s"],`+
		`"owner_response":{"status":200,"body":%s},`+
		`"attacker_response":{"status":200,"body":%s}},`+
		`{"id":"b1","method":"GET","path":"/b/1","owner":"carol","attacker":"dave",`+
		`"private_paths":["$.note"],"ignore_paths":["$.*"],`+
		`"owner_response":{"status":200,"body":%s},`+
		`"attacker_response":{"status":200,"body":%s}}]}`,
		normAuditMarker,
		body(map[string]string{"note": normAuditMarker}),
		body(map[string]string{"note": "x"}),
		body(map[string]string{"note": "carol-note", normAuditMarker: "v1"}),
		body(map[string]string{"note": "y", normAuditMarker: "v2"}))
	dir := t.TempDir()
	path := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{path}, {"--json", path}} {
		code, out, errOut := runNormAudit(args...)
		if code != 0 {
			t.Fatalf("%v: exit=%d stderr=%q", args, code, errOut)
		}
		if strings.Contains(strings.ToLower(out), normAuditMarker) {
			t.Errorf("%v: cross-case marker leaked:\n%s", args, out)
		}
	}
}
