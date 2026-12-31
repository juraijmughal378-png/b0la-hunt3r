package bench

import (
	"math"
	"strings"
	"testing"
	"time"
)

// Lane N continuation 2026-12-31 (wave 4 overall).
//
// Duplicate exports, more spellings: the NTFS
// default-stream key only trimmed an exact
// "::$DATA" suffix, so "a.json::$DATA." /
// "a.json::$data" / padded variants named the same
// file twice; extended-length and device prefixes
// (\\?\, \\.\) did the same for rooted paths.
func TestLaneN2DuplicateADSAndDeviceSpellings20261231(t *testing.T) {
	for _, argv := range [][]string{
		{"a.json::$DATA.", "a.json"},
		{"a.json::$data", "a.json"},
		{"a.json::$DATA ", "a.json"},
		{`\\?\C:\dir\a.json`, `C:\dir\a.json`},
		{`\\.\C:\dir\a.json`, "C:/dir/a.json"},
		{"--spec", "spec.json::$DATA.", "spec.json"},
	} {
		if args, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) = %+v, want duplicate error", argv, args)
		}
	}
	// Positive controls: different drives and a named
	// stream stay distinct.
	if _, err := ParseArgs([]string{`C:\dir\a.json`, `D:\dir\a.json`,
		"a.json:notes", "a.json"}); err != nil {
		t.Errorf("distinct exports refused: %v", err)
	}
}

// Overflow: a hand-built Total of MaxInt64 ns
// printed as billions of ms (and per-iteration /
// per-exchange figures to match) beside clamped
// counts. A bench run is bounded by the iteration
// cap; clamp the total to a day at most.
func TestLaneN2ResultElapsedClamp20261231(t *testing.T) {
	r := Result{Iterations: 1, Exchanges: 1, Signals: 1,
		Total: time.Duration(math.MaxInt64)}
	if text := r.Text(); strings.Contains(text, "9223372036854") {
		t.Errorf("MaxInt64 total rendered:\n%s", text)
	}
	if r.PerIterationMs() > 86400000 || r.PerExchangeMs() > 86400000 {
		t.Errorf("per-figure overflow: %v %v",
			r.PerIterationMs(), r.PerExchangeMs())
	}
	// Control: an ordinary result is unchanged.
	r.Total = 100 * time.Millisecond
	if r.PerIterationMs() != 100 ||
		!strings.Contains(r.Text(), "total: 100.000 ms") {
		t.Errorf("control result changed: %+v\n%s", r, r.Text())
	}
}

// Wave 2 duplicate exports: NFC and NFD spellings
// of one filename are one file on normalisation-
// insensitive filesystems (APFS), so loading both
// doubled the recording. Accent vs no accent and
// case stay distinct (pinned).
func TestLaneN2DuplicateUnicodeNormalisation20261231(t *testing.T) {
	if args, err := ParseArgs([]string{
		"café.json", "café.json",
	}); err == nil {
		t.Errorf("NFC/NFD duplicate = %+v, want error", args)
	}
	if _, err := ParseArgs([]string{
		"café.json", "cafe.json", "Café.json",
	}); err != nil {
		t.Errorf("distinct accented/cased exports refused: %v", err)
	}
}
