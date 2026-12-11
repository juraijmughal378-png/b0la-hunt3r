package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestExamplesParseAndDocumentedCommandsRun verifies the
// examples/ directory end to end: every examples/*.json
// file parses as JSON, and every `b0la-hunt3r ...`
// command documented in examples/README.md (fenced or
// inline) runs successfully against the bundled fixtures.
// A documented command that is expected to fail must be
// marked as such in the README and added to the allowlist
// below with its expected exit code — silently skipping
// one is exactly the drift this test exists to catch.
func TestExamplesParseAndDocumentedCommandsRun(t *testing.T) {
	examplesDir := "../../../examples"
	entries, err := os.ReadDir(examplesDir)
	if err != nil {
		t.Fatal(err)
	}
	jsonCount := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		jsonCount++
		raw, err := os.ReadFile(filepath.Join(examplesDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if !json.Valid(raw) {
			t.Errorf("examples/%s does not parse as JSON", entry.Name())
		}
	}
	if jsonCount == 0 {
		t.Fatal("no examples/*.json files found")
	}

	readme, err := os.ReadFile(filepath.Join(examplesDir, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	// Documented commands: a whole fenced line, or an
	// inline `b0la-hunt3r ...` span. Trailing punctuation
	// from prose (a full stop after a closing backtick is
	// outside the span; a period inside is not expected).
	cmdRe := regexp.MustCompile("(?m)(?:^|`)(b0la-hunt3r [^`\\n]+?)(?:`|$)")
	seen := map[string]bool{}
	commands := []string{}
	for _, m := range cmdRe.FindAllStringSubmatch(string(readme), -1) {
		cmd := strings.TrimSpace(m[1])
		if !seen[cmd] {
			seen[cmd] = true
			commands = append(commands, cmd)
		}
	}
	if len(commands) == 0 {
		t.Fatal("no documented b0la-hunt3r commands in examples/README.md")
	}
	// Expected-failure allowlist: documented command ->
	// expected exit code. Empty today: every documented
	// example command succeeds on the bundled fixtures.
	expectedFailures := map[string]int{}
	for _, cmd := range commands {
		args := strings.Fields(strings.TrimPrefix(cmd, "b0la-hunt3r "))
		for i, arg := range args {
			// README paths are repo-root relative; the
			// test binary runs from go/cmd/b0la-hunt3r.
			if strings.HasPrefix(arg, "examples/") {
				args[i] = "../../../" + arg
			}
		}
		code, _, stderr := runCLI(args...)
		want := expectedFailures[cmd]
		if code != want {
			t.Errorf("documented command %q exit=%d, want %d (stderr: %s)",
				cmd, code, want, stderr)
		}
	}
}
