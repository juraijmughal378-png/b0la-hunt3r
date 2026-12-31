package bench

import (
	"strings"
	"testing"
	"time"
)

// Lane N 2026-12-31 wave3.
//
// Duplicate exports: duplicate detection compared
// filepath.Clean only, so spellings that name the
// same file on the operator's platform loaded one
// recording twice (doubling exchanges, halving the
// per-exchange figure): backslash separators and
// trailing dot/space per path component are stripped
// by Windows path handling, and a trailing "/." or
// "/.." component was already cleaned — these were
// not. The spec/export duplicate check shared the
// same gap.
func TestLaneNDuplicateExportSpellings20261231(t *testing.T) {
	for _, argv := range [][]string{
		{`dir\a.json`, "dir/a.json"},
		{"a.json.", "a.json"},
		{"a.json ", "a.json"},
		{"dir./a.json", "dir/a.json"},
		{"--spec", `dir\spec.json`, "dir/spec.json"},
		{"--spec=spec.json.", "spec.json"},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want duplicate error", argv, args)
		}
	}
	// Positive controls: genuinely distinct files parse,
	// including the pinned case-distinct pair and a
	// single padded name; a fake-clock run still
	// aggregates exactly (ratio recount).
	args, err := ParseArgs([]string{
		"--spec", "spec.json", "--iterations=2",
		"a.json", "A.json", "sub/a.json", " padded.json "})
	if err != nil || len(args.Exports) != 4 {
		t.Fatalf("distinct exports refused: %+v, %v", args, err)
	}
	times := []time.Time{time.Unix(200, 0), time.Unix(200, 100_000_000)}
	i := 0
	clock := func() time.Time { v := times[i]; i++; return v }
	res, err := Run(fixture(), nil, 2, clock)
	if err != nil {
		t.Fatal(err)
	}
	if res.PerIterationMs() != 50 ||
		res.PerExchangeMs() != 50/float64(len(fixture())) {
		t.Errorf("per-iteration/exchange recount wrong: %+v", res)
	}
	if !strings.Contains(res.Text(), "per iteration: 50.000 ms") {
		t.Errorf("control Text changed:\n%s", res.Text())
	}
}

// Wave 2 duplicate spellings: UNC and rooted
// spellings of one export must not load it twice.
func TestLaneNDuplicateUNCSpellings20261231(t *testing.T) {
	for _, argv := range [][]string{
		{`\\server\share\a.json`, "//server/share/a.json"},
		{`\\server\share\a.json`, "/server/share/a.json"},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want duplicate error", argv, args)
		}
	}
	if _, err := ParseArgs([]string{"/server/share/a.json", "/other/a.json"}); err != nil {
		t.Errorf("distinct rooted exports refused: %v", err)
	}
}

// Wave 3 duplicate spellings: the NTFS default-stream
// spelling names the same file on Windows.
func TestLaneNDuplicateDefaultStream20261231(t *testing.T) {
	if args, err := ParseArgs([]string{"a.json::$DATA", "a.json"}); err == nil {
		t.Errorf("ParseArgs default-stream duplicate = %+v, want error", args)
	}
	if _, err := ParseArgs([]string{"a.json:notes", "a.json"}); err != nil {
		t.Errorf("named-stream export refused as duplicate: %v", err)
	}
}
