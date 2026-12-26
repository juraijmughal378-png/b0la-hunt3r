package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/profilediff"
)

// cmdProfileDiff is called directly: main.go wiring is
// the parent's CLI step, so runCLI cannot reach it yet.
func runProfileDiff(t *testing.T, a, b string, flags ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	paths := make([]string, 2)
	for i, body := range []string{a, b} {
		paths[i] = filepath.Join(dir, []string{"a.body", "b.body"}[i])
		if err := os.WriteFile(paths[i], []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	code := cmdProfileDiff(append(flags, paths...), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestProfileDiffEqual(t *testing.T) {
	// Rotating request_id is masked by the JSON profile
	// detected from --content-type: exit 0, and the
	// private body text is never echoed.
	code, out, _ := runProfileDiff(t,
		`{"id":42,"note":"private diary","request_id":"r1"}`,
		`{"id":42,"note":"private diary","request_id":"r2"}`,
		"--content-type", "application/json; charset=utf-8")
	if code != 0 || !strings.Contains(out, "verdict=equal") ||
		!strings.Contains(out, "profile=json") ||
		!strings.Contains(out, "difference_count=0") ||
		!strings.Contains(out, "triage_only=true") ||
		!strings.Contains(out, profilediff.HonestyNote) {
		t.Fatalf("equal exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "private diary") || strings.Contains(out, "request_id") {
		t.Fatalf("equal output echoes body: %s", out)
	}
	// Identical bodies with no type/profile: auto, equal.
	code, out, _ = runProfileDiff(t, "same body", "same body")
	if code != 0 || !strings.Contains(out, "verdict=equal") ||
		!strings.Contains(out, "profile=auto") ||
		!strings.Contains(out, "content_type=-") {
		t.Fatalf("auto equal exit=%d out=%s", code, out)
	}
}

func TestProfileDiffDifferent(t *testing.T) {
	a := `{"id":42,"note":"alice diary","request_id":"r1"}`
	b := `{"id":42,"note":"bob diary","request_id":"r2"}`
	// Text mode: exit 1, path/kind only, no excerpts.
	code, out, _ := runProfileDiff(t, a, b,
		"--content-type", "application/json")
	if code != 1 || !strings.Contains(out, "verdict=different") ||
		!strings.Contains(out, "profile=json") ||
		!strings.Contains(out, profilediff.HonestyNote) {
		t.Fatalf("different exit=%d out=%s", code, out)
	}
	if strings.Contains(out, "alice") || strings.Contains(out, "bob") {
		t.Fatalf("text output echoes body excerpts: %s", out)
	}
	// JSON mode: exit 1 still, Result shape with the
	// differ excerpts inside differences only.
	code, out, _ = runProfileDiff(t, a, b,
		"--content-type", "application/json", "--json")
	var result profilediff.Result
	if code != 1 || json.Unmarshal([]byte(out), &result) != nil {
		t.Fatalf("different json exit=%d out=%s", code, out)
	}
	if result.Verdict != profilediff.VerdictDifferent || result.Equal ||
		result.DifferenceCount < 1 ||
		result.DifferenceCount != len(result.Differences) ||
		!result.TriageOnly || result.HonestyNote != profilediff.HonestyNote {
		t.Fatalf("different json result=%+v", result)
	}
	found := false
	for _, d := range result.Differences {
		if strings.Contains(d.A, "alice") && strings.Contains(d.B, "bob") {
			found = true
		}
	}
	if !found {
		t.Fatalf("json differences lack differ excerpts: %+v", result.Differences)
	}
}

func TestProfileDiffProfileOverride(t *testing.T) {
	// Ad-slot rotation: masked by the JSON profile,
	// not by the HTML one.
	a := `{"id":42,"ad":{"creative":"Shoes"}}`
	b := `{"id":42,"ad":{"creative":"Cars"}}`
	// Under the declared text/html type the rotation
	// survives: different.
	code, out, _ := runProfileDiff(t, a, b,
		"--content-type", "text/html")
	if code != 1 || !strings.Contains(out, "profile=html") {
		t.Fatalf("html-detected exit=%d out=%s", code, out)
	}
	// --profile json overrides detection (the declared
	// type is still reported): equal.
	code, out, _ = runProfileDiff(t, a, b,
		"--profile", "json", "--content-type", "text/html")
	if code != 0 || !strings.Contains(out, "verdict=equal") ||
		!strings.Contains(out, "profile=json") ||
		!strings.Contains(out, "content_type=text/html") {
		t.Fatalf("override exit=%d out=%s", code, out)
	}
	// --profile auto keeps Content-Type detection.
	code, out, _ = runProfileDiff(t, a, b,
		"--profile", "auto", "--content-type", "application/json")
	if code != 0 || !strings.Contains(out, "profile=json") {
		t.Fatalf("auto-detection exit=%d out=%s", code, out)
	}
	// Unknown profile: exit 2, valid set listed,
	// supplied value withheld.
	code, _, errOut := runProfileDiff(t, a, b,
		"--profile", "should-not-echo")
	if code != 2 || strings.Contains(errOut, "should-not-echo") ||
		!strings.Contains(errOut, "auto, json, html, xml, form or text") {
		t.Fatalf("bad profile exit=%d err=%s", code, errOut)
	}
}

func TestProfileDiffFlagHandling(t *testing.T) {
	var stdout, stderr bytes.Buffer
	// Unknown flag: exit 2, usage only, value withheld.
	if code := cmdProfileDiff(
		[]string{"--bogus=should-not-echo", "a", "b"},
		&stdout, &stderr); code != 2 ||
		strings.Contains(stderr.String(), "should-not-echo") ||
		!strings.Contains(stderr.String(), "profile-diff") {
		t.Fatalf("unknown flag code=%d err=%s", code, stderr.String())
	}
	for _, argv := range [][]string{
		{},                                 // no files
		{"only-one"},                       // one file
		{"a", "b", "c"},                    // three files
		{"--profile"},                      // missing value
		{"--profile", "--json", "a", "b"},  // flag as value
		{"--json", "--json", "a", "b"},     // duplicate flag
		{"--content-type", "  ", "a", "b"}, // blank type
		{"--profile", "", "a", "b"},        // blank profile
	} {
		stdout.Reset()
		stderr.Reset()
		if code := cmdProfileDiff(argv, &stdout, &stderr); code != 2 {
			t.Fatalf("argv %v exit=%d, want 2 (out=%s err=%s)",
				argv, code, stdout.String(), stderr.String())
		}
	}
	// Missing input file: exit 2, no verdict printed.
	dir := t.TempDir()
	present := filepath.Join(dir, "a.body")
	if err := os.WriteFile(present, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := cmdProfileDiff(
		[]string{present, filepath.Join(dir, "missing.body")},
		&stdout, &stderr); code != 2 || stdout.Len() != 0 {
		t.Fatalf("missing file code=%d out=%s err=%s",
			code, stdout.String(), stderr.String())
	}
}

// --baseline learned-variance advisory (2026-12-26):
// noise-only pair reports equivalent=true, private
// difference equivalent=false, fewer than 3 baselines
// is a usage error. Exit code stays the profile verdict.
func TestProfileDiffBaselineVariance(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	b1 := write("b1.json", `{"owner":"alice","ts":1,"request_id":"r1"}`)
	b2 := write("b2.json", `{"owner":"alice","ts":2,"request_id":"r2"}`)
	b3 := write("b3.json", `{"owner":"alice","ts":3,"request_id":"r3"}`)
	a := write("a.json", `{"owner":"alice","ts":1,"request_id":"r1"}`)
	noise := write("noise.json", `{"owner":"alice","ts":99,"request_id":"r9"}`)
	priv := write("priv.json", `{"owner":"bob","ts":1,"request_id":"r1"}`)

	code, out, _ := runCLI("profile-diff",
		"--baseline", b1, "--baseline", b2, "--baseline", b3, a, noise)
	if !strings.Contains(out, "equivalent=true") ||
		!strings.Contains(out, "oracle decides") {
		t.Fatalf("noise exit=%d out=%s", code, out)
	}
	code, out, _ = runCLI("profile-diff",
		"--baseline", b1, "--baseline", b2, "--baseline", b3, a, priv)
	if code != 1 || !strings.Contains(out, "equivalent=false") {
		t.Fatalf("private exit=%d out=%s", code, out)
	}
	code, _, _ = runCLI("profile-diff", "--baseline", b1, a, noise)
	if code != 2 {
		t.Fatalf("one baseline exit=%d, want 2", code)
	}
	code, out, _ = runCLI("profile-diff", "--json",
		"--baseline", b1, "--baseline", b2, "--baseline", b3, a, noise)
	if !strings.Contains(out, `"variance"`) || !strings.Contains(out, `"equivalent": true`) {
		t.Fatalf("json exit=%d out=%s", code, out)
	}
}
