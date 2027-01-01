package main

import (
	"bufio"
	"strings"
	"testing"
)

// Wave3 lane D (2026-12-31): adversarial menu input.
// The choice and the follow-up answers were read with an
// unbounded ReadString, so one endless line on stdin
// grew memory without limit. Lines are now capped at
// menuMaxLine with the remainder discarded, and the
// next prompt still starts at a line boundary.
func TestLaneDWave3MenuBoundedLine(t *testing.T) {
	// A megabyte-long choice line is one invalid choice,
	// not a hang or an allocation blowup.
	code, out, _ := runMenuTimeout(t, strings.Repeat("9", 1<<20)+"\n")
	if code != 1 || !strings.Contains(out, "Invalid choice") {
		t.Fatalf("huge choice: exit = %d, want 1 invalid", code)
	}
	// A huge follow-up answer is refused as too long
	// (lane F 2027-01-01: truncation could silently
	// turn an overlong line into a valid path), never
	// handed to the routed command.
	code, _, errOut := runMenuTimeout(t,
		"1\n"+strings.Repeat("a", 1<<20)+"\n")
	if code != 2 || !strings.Contains(errOut, "ERROR: input line too long") {
		t.Fatalf("huge path: exit = %d stderr = %q, want 2 too-long", code, errOut)
	}
	// Discarding the over-cap remainder keeps the reader
	// at a line boundary: the next line reads cleanly.
	r := bufio.NewReader(strings.NewReader(
		strings.Repeat("x", menuMaxLine*3) + "\n0\n"))
	if got := readMenuLine(r); len(got) != menuMaxLine {
		t.Fatalf("readMenuLine retained %d bytes, want cap %d", len(got), menuMaxLine)
	}
	if got := readMenuLine(r); got != "0\n" {
		t.Fatalf("next line = %q, want %q", got, "0\n")
	}
	// EOF without a newline returns what arrived.
	r = bufio.NewReader(strings.NewReader("0"))
	if got := readMenuLine(r); got != "0" {
		t.Fatalf("EOF line = %q, want %q", got, "0")
	}
	// Ordinary spellings still route: surrounding
	// whitespace and CRLF are trimmed, a bare 0 exits.
	for _, input := range []string{"0\n", " 0 \n", "0\r\n", "\t8\n"} {
		if code, _, _ := runMenu(input); code != 0 {
			t.Errorf("input %q: exit = %d, want 0", input, code)
		}
	}
	// Lookalike choices stay invalid: leading zero,
	// sign, trailing junk, NUL and non-ASCII digits are
	// not silently coerced into a route.
	for _, input := range []string{
		"01\n", "+1\n", "1x\n", "1 2\n", "\x001\n", "١\n", "１\n",
	} {
		if code, _, _ := runMenu(input); code != 1 {
			t.Errorf("input %q: exit = %d, want 1", input, code)
		}
	}
}
