package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Review3 2026-12-22, cmd surfaces: profile-diff echoed a
// supplied --content-type (terminal escapes included) and
// the input path (via readFileCapped's error) raw to
// stdout/stderr; verify-pack printed crafted pack
// filenames raw. All must be neutralised.
func TestReview3ProfileDiffContentTypeInjection(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.txt")
	b := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(a, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ct := range []string{
		"text/plain\x1b[2J\x1b[HFAKE",
		"text/plain\ninjected: line",
		"text/plain\u202e",
		strings.Repeat("a", 600),
	} {
		code, out, errOut := runCLI("profile-diff",
			"--content-type", ct, a, b)
		if code != 2 {
			t.Errorf("content-type %q: exit=%d out=%q err=%q, want 2",
				ct, code, out, errOut)
		}
		if strings.ContainsRune(out+errOut, '\x1b') ||
			strings.ContainsRune(out+errOut, '\u202e') {
			t.Errorf("content-type %q echoed raw: out=%q err=%q", ct, out, errOut)
		}
	}
	// A normal type still works.
	if code, _, errOut := runCLI("profile-diff",
		"--content-type", "text/plain; charset=utf-8", a, b); code != 1 || errOut != "" {
		t.Errorf("normal content-type exit=%d err=%q, want 1", code, errOut)
	}
}

func TestReview3ProfileDiffPathNotEchoed(t *testing.T) {
	dir := t.TempDir()
	b := filepath.Join(dir, "b.txt")
	if err := os.WriteFile(b, []byte("y"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "no\x1b[2Jsuch.txt")
	code, out, errOut := runCLI("profile-diff", missing, b)
	if code != 2 {
		t.Fatalf("exit=%d, want 2", code)
	}
	if strings.ContainsRune(out+errOut, '\x1b') ||
		strings.Contains(errOut, "such.txt") {
		t.Errorf("input path echoed: out=%q err=%q", out, errOut)
	}
}

func TestReview3VerifyPackEvilFilename(t *testing.T) {
	dir := t.TempDir()
	evil := "evil\x1b[2J\x1b[HFAKE\nline"
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, evil)); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"verify-pack", dir},
		{"verify-pack", "--json", dir},
		{"verify-pack", "--write-manifest", dir},
	} {
		_, out, errOut := runCLI(args...)
		if strings.ContainsRune(out+errOut, '\x1b') {
			t.Errorf("%v: raw ESC in out=%q err=%q", args, out, errOut)
		}
		if strings.Contains(out+errOut, "FAKE\nline") {
			t.Errorf("%v: newline injection in out=%q err=%q", args, out, errOut)
		}
	}
}

// Provider-token secrets in compared bodies must not reach
// profile-diff output in either mode.
func TestReview3ProfileDiffSecretNotEchoed(t *testing.T) {
	dir := t.TempDir()
	secret := "ghp_" + "1234567890ABCDEFGHIJ1234"
	a := filepath.Join(dir, "a.json")
	b := filepath.Join(dir, "b.json")
	if err := os.WriteFile(a,
		[]byte(`{"note":"`+secret+`","`+secret+`":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte(`{"note":"other"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"profile-diff", a, b},
		{"profile-diff", "--json", a, b},
	} {
		_, out, errOut := runCLI(args...)
		if strings.Contains(out+errOut, secret) {
			t.Errorf("%v leaked secret: out=%q err=%q", args, out, errOut)
		}
	}
}
