package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Lane F 2027-01-01 (wave 2): adversarial deepening of
// mutation-audit CLI 206 integration — menu overlong
// truncation-to-valid, text-mode writer failure, mixed
// all-verdict/all-gate client-report conversion, menu
// EOF spellings, and cross-surface claim pins.

func TestLaneFMenuOverlongTruncatesToValid(t *testing.T) {
	// A choice line longer than the menu cap whose
	// retained prefix trims to "16" must not silently
	// discard the suffix and route: the operator typed
	// more than a choice, so it is an invalid choice.
	choice := "16" + strings.Repeat(" ", menuMaxLine) + "GARBAGE\n" +
		"../../../examples/mutation-audit.json\n"
	code, out, _ := runMenuTimeout(t, choice)
	if code != 1 || !strings.Contains(out, "Invalid choice") {
		t.Errorf("overlong choice exit=%d, want 1 invalid:\n%s",
			code, out[max(0, len(out)-400):])
	}
	if strings.Contains(out, "Mutation audit cases file:") {
		t.Errorf("overlong choice routed to [16] despite suffix")
	}
	// Same for the [16] path line: a real path padded to
	// the cap with a garbage suffix must not open the
	// truncated path as if the suffix never existed.
	path := "../../../examples/mutation-audit.json"
	padded := path + strings.Repeat(" ", menuMaxLine) + "GARBAGE"
	code, out, errOut := runMenuTimeout(t, "16\n"+padded+"\n")
	if code != 2 {
		t.Errorf("overlong [16] path exit=%d stderr=%q, want 2", code, errOut)
	}
	if strings.Contains(out, "gate: PASS") {
		t.Errorf("overlong [16] path opened truncated path:\n%s", out)
	}
	// A line exactly at the cap is not overlong: choice
	// "16" plus spaces to exactly menuMaxLine bytes
	// (newline excluded) still routes.
	exact := "16" + strings.Repeat(" ", menuMaxLine-2) + "\n" + path + "\n"
	code, out, errOut = runMenuTimeout(t, exact)
	if code != 0 || !strings.Contains(out, "gate: PASS") {
		t.Errorf("exact-cap choice exit=%d stderr=%q, want 0 PASS", code, errOut)
	}
}

type laneFFailWriter struct{ budget int }

func (w *laneFFailWriter) Write(p []byte) (int, error) {
	if w.budget <= 0 {
		return 0, errors.New("lane-f writer failure")
	}
	if len(p) > w.budget {
		n := w.budget
		w.budget = 0
		return n, errors.New("lane-f writer failure")
	}
	w.budget -= len(p)
	return len(p), nil
}

func TestLaneFMutationAuditTextFailingWriter(t *testing.T) {
	// Text mode must report a writer failure like JSON
	// mode does (exit 2), not claim success (0) or a
	// gate trip (1) for a report nobody received.
	path := writeMutationAuditCases(t, "confirmed")
	for _, tc := range []struct {
		name   string
		args   []string
		budget int
	}{
		{"text immediate", []string{path}, 0},
		{"text gated immediate", []string{"--fail-on-confirmed", path}, 0},
		{"text mid-stream", []string{path}, 40},
		{"json mid-stream", []string{"--json", path}, 40},
	} {
		var errb bytes.Buffer
		code := cmdMutationAudit(tc.args,
			&laneFFailWriter{budget: tc.budget}, &errb)
		if code != 2 {
			t.Errorf("%s: exit=%d, want 2 (stderr=%q)", tc.name, code, errb.String())
		}
		if strings.Contains(errb.String(), mutationAuditMarker) {
			t.Errorf("%s: writer error echoes marker", tc.name)
		}
	}
}

func TestLaneFMenu16EOFSpellings(t *testing.T) {
	// EOF immediately after the choice (no newline):
	// the path prompt still runs and EOF there is a
	// clean refusal, never a hang or a default file.
	code, out, _ := runMenuTimeout(t, "16")
	if code != 2 || !strings.Contains(out, "Mutation audit cases file: ") {
		t.Errorf("[16] EOF-no-newline exit=%d, want 2 with prompt", code)
	}
	// Path with no trailing newline at EOF still routes.
	code, out, errOut := runMenuTimeout(t,
		"16\n../../../examples/mutation-audit.json")
	if code != 0 || !strings.Contains(out, "gate: PASS") {
		t.Errorf("[16] path EOF exit=%d stderr=%q, want 0 PASS", code, errOut)
	}
	// BOM, NUL and fullwidth spellings are not coerced.
	for _, input := range []string{
		"\ufeff16\n", "16\x00\n", "１６\n", "16.0\n", "-16\n",
	} {
		if code, _, _ := runMenuTimeout(t, input); code != 1 {
			t.Errorf("input %q: exit=%d, want 1 invalid", input, code)
		}
	}
}

func TestLaneFClientReportAllVerdictsAllGates(t *testing.T) {
	// One report carrying every verdict once, converted
	// with every gate tripped: counts, all three gate
	// reasons in producer order, and only the confirmed
	// row listed — in both formats.
	kinds := []string{"confirmed", "enforced", "spec_behaviour",
		"accepted_no_effect", "already_accessible", "inconclusive"}
	var cases []string
	for _, kind := range kinds {
		one := mutationAuditCaseJSON(kind)
		one = strings.TrimSuffix(strings.TrimPrefix(one, `{"cases":[`), `]}`)
		cases = append(cases, one)
	}
	dir := t.TempDir()
	casesPath := filepath.Join(dir, "cases.json")
	if err := os.WriteFile(casesPath,
		[]byte(`{"cases":[`+strings.Join(cases, ",")+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, maJSON, errOut := runCLI("mutation-audit", "--json",
		"--fail-on-confirmed", "--fail-on-inconclusive",
		"--max-confirmed=0", casesPath)
	if code != 1 {
		t.Fatalf("mutation-audit all-gates exit=%d stderr=%s", code, errOut)
	}
	sum, err := mutationAuditSummaryFromJSON([]byte(maJSON))
	if err != nil {
		t.Fatal(err)
	}
	wantReasons := []string{"confirmed present",
		"inconclusive present", "confirmed 1 exceeds max 0"}
	if strings.Join(sum.GateReasons, "|") != strings.Join(wantReasons, "|") {
		t.Errorf("gate reasons=%q, want %q", sum.GateReasons, wantReasons)
	}
	if len(sum.ConfirmedLine) != 1 ||
		!strings.HasPrefix(sum.ConfirmedLine[0], "#0 verb_swap ") {
		t.Errorf("confirmed lines=%q, want only row #0", sum.ConfirmedLine)
	}
	maPath := filepath.Join(dir, "ma.json")
	if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		for _, want := range []string{
			"Cases: 6; confirmed: 1; enforced: 1; spec_behaviour: 1; " +
				"accepted_no_effect: 1; already_accessible: 1; inconclusive: 1",
			"confirmed present; inconclusive present; confirmed 1 exceeds max 0",
			"inconclusive is not a pass",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s missing %q", format, want)
			}
		}
		if strings.Contains(out, mutationAuditMarker) ||
			strings.Contains(out, mutationAuditQuery) {
			t.Errorf("%s leaked marker/query", format)
		}
	}
}

func TestLaneFCrossSurfaceMutationClaims(t *testing.T) {
	// README/examples claims a reader can check: CLI
	// count, menu range, and the example's quoted
	// verdict counts against a fresh run. install.sh
	// has its own 1-2 menu and must not claim the Go
	// menu range.
	readme, err := os.ReadFile("../../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"CLI-206_commands", "[1]-[16]"} {
		if !strings.Contains(string(readme), want) {
			t.Errorf("README.md missing %q", want)
		}
	}
	install, err := os.ReadFile("../../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(install), "[1]-[15]") ||
		strings.Contains(string(install), "1 to 15") {
		t.Errorf("install.sh claims a stale menu range")
	}
	examples, err := os.ReadFile("../../../examples/README.md")
	if err != nil {
		t.Fatal(err)
	}
	quoted := "6 cases: 1 confirmed, 1 enforced,\n  2 spec_behaviour, 1 accepted_no_effect,\n  1 inconclusive"
	if !strings.Contains(string(examples), quoted) {
		t.Fatalf("examples/README.md no longer quotes %q", quoted)
	}
	code, out, errOut := runCLI("mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	if code != 0 {
		t.Fatalf("example exit=%d stderr=%s", code, errOut)
	}
	sum, err := mutationAuditSummaryFromJSON([]byte(out))
	if err != nil {
		t.Fatal(err)
	}
	if sum.Total != 6 || sum.Confirmed != 1 || sum.Enforced != 1 ||
		sum.SpecBehaviour != 2 || sum.AcceptedNoEffect != 1 ||
		sum.AlreadyAccessible != 0 || sum.Inconclusive != 1 {
		t.Errorf("example counts %+v != examples/README.md quote", sum)
	}
}

func TestLaneFMenuCRLFAtCap(t *testing.T) {
	// CRLF must not shrink the usable cap by one: a
	// choice line whose content is exactly menuMaxLine
	// bytes before the \r\n still routes, like LF.
	path := "../../../examples/mutation-audit.json"
	choice := "16" + strings.Repeat(" ", menuMaxLine-2) + "\r\n" + path + "\r\n"
	code, out, errOut := runMenuTimeout(t, choice)
	if code != 0 || !strings.Contains(out, "gate: PASS") {
		t.Errorf("CRLF exact-cap choice exit=%d stderr=%q, want 0 PASS", code, errOut)
	}
	// One byte past the cap with CRLF is still overlong.
	choice = "16" + strings.Repeat(" ", menuMaxLine-1) + "\r\n" + path + "\n"
	code, out, _ = runMenuTimeout(t, choice)
	if code != 1 || strings.Contains(out, "Mutation audit cases file:") {
		t.Errorf("CRLF over-cap choice exit=%d, want 1 invalid", code)
	}
}

func TestLaneFMenu16EmptyAndFlaglikePath(t *testing.T) {
	for name, input := range map[string]string{
		"empty line":  "16\n\n",
		"spaces only": "16\n   \n",
		"flag-like":   "16\n--json\n",
		"dash file":   "16\n-cases.json\n",
	} {
		code, out, errOut := runMenuTimeout(t, input)
		if code != 2 || strings.Contains(out, "gate:") {
			t.Errorf("%s: exit=%d, want 2 no report (stderr=%q)", name, code, errOut)
		}
	}
}

func TestLaneFConfirmedCapBoundary(t *testing.T) {
	// Exactly 50 confirmed lists all rows with no subset
	// note; 51 lists 50 with the subset note.
	for _, n := range []int{50, 51} {
		var cases []string
		for i := 0; i < n; i++ {
			one := mutationAuditCaseJSON("confirmed")
			one = strings.Replace(one, `"id":"c-confirmed"`,
				`"id":"cap-`+strings.Repeat("x", 0)+strconv.Itoa(i)+`"`, 1)
			one = strings.TrimSuffix(strings.TrimPrefix(one, `{"cases":[`), `]}`)
			cases = append(cases, one)
		}
		dir := t.TempDir()
		casesPath := filepath.Join(dir, "cases.json")
		if err := os.WriteFile(casesPath,
			[]byte(`{"cases":[`+strings.Join(cases, ",")+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_, maJSON, _ := runCLI("mutation-audit", "--json", casesPath)
		sum, err := mutationAuditSummaryFromJSON([]byte(maJSON))
		if err != nil {
			t.Fatal(err)
		}
		if sum.Confirmed != n || len(sum.ConfirmedLine) != 50 {
			t.Errorf("n=%d confirmed=%d lines=%d, want %d/50",
				n, sum.Confirmed, len(sum.ConfirmedLine), n)
		}
		maPath := filepath.Join(dir, "ma.json")
		if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := runCLI("client-report",
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("n=%d client-report exit=%d stderr=%s", n, code, errOut)
		}
		subset := strings.Contains(out, "showing 50 of 51")
		if n == 50 && (subset || !strings.Contains(out, "Confirmed rows:")) {
			t.Errorf("n=50 must list all rows without subset note")
		}
		if n == 51 && !subset {
			t.Errorf("n=51 missing subset note")
		}
	}
}

func TestLaneFInconclusiveOnlyGateConverts(t *testing.T) {
	// Gate tripped with zero confirmed: conversion keeps
	// the reason, lists no confirmed rows, and never
	// renders a pass.
	dir := t.TempDir()
	path := writeMutationAuditCases(t, "inconclusive")
	code, maJSON, _ := runCLI("mutation-audit", "--json",
		"--fail-on-inconclusive", path)
	if code != 1 {
		t.Fatalf("exit=%d, want gate trip 1", code)
	}
	maPath := filepath.Join(dir, "ma.json")
	if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, errOut := runCLI("client-report", "--format", format,
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 {
			t.Fatalf("%s exit=%d stderr=%s", format, code, errOut)
		}
		if !strings.Contains(out, "inconclusive present") ||
			strings.Contains(out, "Confirmed rows") {
			t.Errorf("%s: want inconclusive reason, no confirmed rows", format)
		}
	}
	// Max spellings the sibling audit CLIs also accept
	// via strconv.Atoi stay accepted here (pinned, so a
	// future tightening is a deliberate cross-CLI change).
	example := "../../../examples/mutation-audit.json"
	for _, arg := range []string{"--max-confirmed=+1", "--max-confirmed=01",
		"--max-confirmed=9223372036854775807"} {
		if code, _, errOut := runMutationAudit(arg, example); code != 0 {
			t.Errorf("%s exit=%d stderr=%q, want 0", arg, code, errOut)
		}
	}
}

func TestLaneFMenuMultiAskOverflowStopsPrompting(t *testing.T) {
	// [10] asks two files: an overlong first answer is
	// refused without prompting for the second file.
	long := strings.Repeat("a", menuMaxLine+100)
	code, out, errOut := runMenuTimeout(t, "10\n"+long+"\n")
	if code != 2 || !strings.Contains(errOut, "input line too long") {
		t.Errorf("[10] overlong first exit=%d stderr=%q", code, errOut)
	}
	if strings.Contains(out, "Executed record file:") {
		t.Errorf("[10] prompted for second file after overflow refusal")
	}
	// Overflow on the second answer also refuses.
	code, _, errOut = runMenuTimeout(t,
		"10\n../../../examples/permplan-sample-request.json\n"+long+"\n")
	if code != 2 || !strings.Contains(errOut, "input line too long") {
		t.Errorf("[10] overlong second exit=%d stderr=%q", code, errOut)
	}
}

func TestLaneFConversionPropertySweep(t *testing.T) {
	// Deterministic verdict mixes: conversion counts
	// always sum to the case count, confirmed lines are
	// exactly the confirmed rows (capped), and gate
	// tripping matches the exit code.
	kinds := []string{"confirmed", "enforced", "spec_behaviour",
		"accepted_no_effect", "already_accessible", "inconclusive"}
	seed := uint32(20270101)
	next := func(n int) int {
		seed = seed*1664525 + 1013904223
		return int(seed>>16) % n
	}
	for trial := 0; trial < 40; trial++ {
		n := 1 + next(12)
		want := map[string]int{}
		var cases []string
		for i := 0; i < n; i++ {
			kind := kinds[next(len(kinds))]
			want[kind]++
			one := mutationAuditCaseJSON(kind)
			one = strings.Replace(one, `"id":"c-`+kind+`"`,
				`"id":"p-`+strconv.Itoa(trial)+`-`+strconv.Itoa(i)+`"`, 1)
			one = strings.TrimSuffix(strings.TrimPrefix(one, `{"cases":[`), `]}`)
			cases = append(cases, one)
		}
		path := writeMutationAuditRaw(t,
			`{"cases":[`+strings.Join(cases, ",")+`]}`)
		args := []string{"--json"}
		if trial%2 == 0 {
			args = append(args, "--fail-on-confirmed",
				"--fail-on-inconclusive")
		}
		code, out, errOut := runMutationAudit(append(args, path)...)
		if code != 0 && code != 1 {
			t.Fatalf("trial %d exit=%d stderr=%q", trial, code, errOut)
		}
		sum, err := mutationAuditSummaryFromJSON([]byte(out))
		if err != nil {
			t.Fatalf("trial %d conversion: %v", trial, err)
		}
		got := map[string]int{
			"confirmed": sum.Confirmed, "enforced": sum.Enforced,
			"spec_behaviour":     sum.SpecBehaviour,
			"accepted_no_effect": sum.AcceptedNoEffect,
			"already_accessible": sum.AlreadyAccessible,
			"inconclusive":       sum.Inconclusive,
		}
		for _, kind := range kinds {
			if got[kind] != want[kind] {
				t.Errorf("trial %d %s=%d want %d", trial, kind, got[kind], want[kind])
			}
		}
		if sum.Total != n || len(sum.ConfirmedLine) != want["confirmed"] {
			t.Errorf("trial %d total=%d lines=%d want %d/%d",
				trial, sum.Total, len(sum.ConfirmedLine), n, want["confirmed"])
		}
		if (code == 1) != sum.GateTripped {
			t.Errorf("trial %d exit=%d gateTripped=%v", trial, code, sum.GateTripped)
		}
		if strings.Contains(out, mutationAuditMarker) ||
			strings.Contains(out, mutationAuditQuery) {
			t.Errorf("trial %d leaked marker/query", trial)
		}
	}
}

func TestLaneFMenuEveryAskRouteOverflow(t *testing.T) {
	// Every menu route that prompts for a file refuses
	// an overlong answer the same way; none truncates
	// it into a path the routed command then opens.
	long := strings.Repeat("a", menuMaxLine+10)
	for _, choice := range []string{"1", "2", "9", "13", "14", "15", "16"} {
		code, out, errOut := runMenuTimeout(t, choice+"\n"+long+"\n")
		if code != 2 || !strings.Contains(errOut, "input line too long") {
			t.Errorf("[%s] overlong exit=%d stderr=%q, want 2 too-long",
				choice, code, errOut)
		}
		if strings.Contains(out, "gate:") {
			t.Errorf("[%s] overlong answer produced a report", choice)
		}
	}
	// Overlong choice lines never route, even when the
	// retained prefix is a valid exit/about choice.
	for _, choice := range []string{"0", "8", "16"} {
		input := choice + strings.Repeat(" ", menuMaxLine) + "X\n"
		code, out, _ := runMenuTimeout(t, input)
		if code != 1 || !strings.Contains(out, "Invalid choice") {
			t.Errorf("overlong choice %q exit=%d, want 1 invalid", choice, code)
		}
	}
}

type laneFChunkReader struct {
	data []byte
	err  error
}

func (r *laneFChunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		return 0, errors.New("EOF")
	}
	n := copy(p[:1], r.data) // one byte per Read
	r.data = r.data[n:]
	return n, nil
}

func TestLaneFMenuChunkedAndFailingStdin(t *testing.T) {
	// One-byte-at-a-time stdin routes identically,
	// including the overlong refusal.
	var out, errb bytes.Buffer
	code := cmdMenuIO(&laneFChunkReader{
		data: []byte("16\n../../../examples/mutation-audit.json\n"),
	}, &out, &errb)
	if code != 0 || !strings.Contains(out.String(), "gate: PASS") {
		t.Errorf("chunked [16] exit=%d stderr=%q", code, errb.String())
	}
	out.Reset()
	errb.Reset()
	code = cmdMenuIO(&laneFChunkReader{
		data: []byte("16\n" + strings.Repeat("a", menuMaxLine+5) + "\n"),
	}, &out, &errb)
	if code != 2 || !strings.Contains(errb.String(), "input line too long") {
		t.Errorf("chunked overlong exit=%d stderr=%q", code, errb.String())
	}
	// A stdin read error at the path prompt is a clean
	// refusal, not a hang or a default file.
	out.Reset()
	errb.Reset()
	code = cmdMenuIO(&laneFChunkReader{
		data: []byte("16\n"), err: errors.New("lane-f stdin failure"),
	}, &out, &errb)
	if code != 2 || strings.Contains(out.String(), "gate:") {
		t.Errorf("failing stdin exit=%d stderr=%q, want 2", code, errb.String())
	}
}

func TestLaneFStateEffectConfirmedConversion(t *testing.T) {
	// Confirmed by state effect only (marker=false,
	// state_effect=true) converts with that exact line;
	// the planted value never reaches the client report.
	content := `{"cases":[{"id":"plant-1","kind":"duplicate_field",` +
		`"path":"/api/orders/42","owner":"alice","attacker":"bob",` +
		`"baseline_method":"PUT","mutated_method":"PUT",` +
		`"private_markers":["` + mutationAuditMarker + `"],` +
		`"planted_value":"` + mutationAuditPlanted + `",` +
		`"baseline_response":{"status":403,"body":"forbidden"},` +
		`"mutated_response":{"status":200,"body":"{\"ok\":true}"},` +
		`"readback_before":{"status":200,"body":"{\"note\":\"original\"}"},` +
		`"readback_after":{"status":200,"body":"{\"note\":\"` +
		mutationAuditPlanted + `\"}"}}]}`
	path := writeMutationAuditRaw(t, content)
	code, maJSON, errOut := runCLI("mutation-audit", "--json", path)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%s", code, errOut)
	}
	sum, err := mutationAuditSummaryFromJSON([]byte(maJSON))
	if err != nil {
		t.Fatal(err)
	}
	want := "#0 duplicate_field /api/orders/42 owner alice attacker bob " +
		"baseline 403 mutated 200 marker false state_effect true"
	if len(sum.ConfirmedLine) != 1 || sum.ConfirmedLine[0] != want {
		t.Errorf("confirmed line=%q, want %q", sum.ConfirmedLine, want)
	}
	dir := t.TempDir()
	maPath := filepath.Join(dir, "ma.json")
	if err := os.WriteFile(maPath, []byte(maJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"md", "html"} {
		code, out, _ := runCLI("client-report", "--format", format,
			"--mutation-audit", maPath,
			"../../../examples/client-report-sample-pack.json")
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("%s missing state-effect line (exit=%d)", format, code)
		}
		if strings.Contains(out, mutationAuditPlanted) ||
			strings.Contains(out, mutationAuditMarker) {
			t.Errorf("%s leaked planted/marker", format)
		}
	}
}

func TestLaneFMutationReportEncodingShapes(t *testing.T) {
	// A genuine report re-saved with CRLF line endings
	// still converts; a BOM-prefixed copy is refused
	// (strict JSON), never silently repaired.
	_, maJSON, _ := runCLI("mutation-audit", "--json",
		"../../../examples/mutation-audit.json")
	crlf := strings.ReplaceAll(maJSON, "\n", "\r\n")
	if _, err := mutationAuditSummaryFromJSON([]byte(crlf)); err != nil {
		t.Errorf("CRLF report refused: %v", err)
	}
	if _, err := mutationAuditSummaryFromJSON(
		[]byte("\ufeff" + maJSON)); err == nil {
		t.Errorf("BOM-prefixed report accepted")
	}
	// Trailing blank lines convert; trailing junk does not.
	if _, err := mutationAuditSummaryFromJSON(
		[]byte(maJSON + "\n\n")); err != nil {
		t.Errorf("trailing blank lines refused: %v", err)
	}
	if _, err := mutationAuditSummaryFromJSON(
		[]byte(maJSON + "x")); err == nil {
		t.Errorf("trailing junk accepted")
	}
}

func TestLaneFMenu16QuotedAndSplitChoice(t *testing.T) {
	// The menu does not unquote paths or join split
	// choices: both refuse cleanly and the quoted
	// secret-bearing name is not echoed back.
	code, out, errOut := runMenuTimeout(t,
		"16\n\"../../../examples/mutation-audit.json\"\n")
	if code != 2 || strings.Contains(out, "gate:") {
		t.Errorf("quoted path exit=%d, want 2 refusal", code)
	}
	if strings.Contains(errOut, "mutation-audit.json") {
		t.Errorf("quoted path echoed on stderr: %q", errOut)
	}
	for _, input := range []string{"1 6\n", "16 16\n", "\t16\t16\n"} {
		if code, _, _ := runMenuTimeout(t, input); code != 1 {
			t.Errorf("input %q exit=%d, want 1 invalid", input, code)
		}
	}
	// Tab padding around a single choice still routes.
	code, out, _ = runMenuTimeout(t,
		"\t16\t\n\t../../../examples/mutation-audit.json\t\n")
	if code != 0 || !strings.Contains(out, "gate: PASS") {
		t.Errorf("tab-padded [16] exit=%d, want 0 PASS", code)
	}
}
