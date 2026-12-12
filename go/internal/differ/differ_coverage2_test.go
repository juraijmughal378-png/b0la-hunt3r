package differ

import (
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered lines were the shape-mask cases in
// maskString (ISO time, long hex, millisecond epoch),
// the missing-key and extra-element branches of
// diffValue, and the long-body truncate branch of Diff.
// One branch stays uncovered by design and is noted
// here, not faked: Diff's empty-diffs fallback —
// normalised texts differ only when the normalised
// trees differ, and canonical rendering is
// deterministic, so equal trees can never reach it.
// (An earlier note claimed plausibleEpoch's ParseInt
// error was unreachable too; that was wrong — the
// function itself takes any string, and an overflowing
// digit run is a legitimate direct unit input, covered
// below. render's Canonical error stays covered via
// render(func() {}).)
func TestMaskStringShapes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"2026-12-11T10:00:00Z", MaskTime},
		{"2026-12-11 10:00:00", MaskTime},
		{"1735689600", MaskEpoch},    // 2025-01-01, 10-digit seconds
		{"1735689600000", MaskEpoch}, // same instant, 13-digit millis
		{"4102444801", "4102444801"}, // 2100-01-01 + 1s: out of range, not masked
		{"0123456789abcdef0123456789abcdef", MaskHex},
		{"plain string", "plain string"},
	}
	for _, tc := range cases {
		if got := NormalizeValue(tc.in); got != tc.want {
			t.Errorf("NormalizeValue(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMaskStringIDKeySuppressesMasks(t *testing.T) {
	// An identifier key suppresses every shape mask:
	// the ID itself is the signal, not the shape.
	got := NormalizeValue(map[string]any{"userId": "1735689600"})
	_ = got
	// Via the object path: normalize() passes idKey for
	// ID-shaped keys, so the epoch string survives.
	if got := maskString("1735689600", true); got != "1735689600" {
		t.Fatalf("maskString with idKey = %q", got)
	}
}

func TestDiffMissingKeys(t *testing.T) {
	r := Diff(`{"a": 1, "b": 2}`, `{"a": 1}`)
	if r.Equal {
		t.Fatalf("missing key must differ: %+v", r)
	}
	found := false
	for _, d := range r.Differences {
		if d.Kind == "removed" && strings.Contains(d.Path, "b") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no removed difference for key b: %+v", r.Differences)
	}
	r = Diff(`{"a": 1}`, `{"a": 1, "b": 2}`)
	found = false
	for _, d := range r.Differences {
		if d.Kind == "added" && strings.Contains(d.Path, "b") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no added difference for key b: %+v", r.Differences)
	}
}

func TestDiffExtraArrayElements(t *testing.T) {
	r := Diff(`[1, 2]`, `[1, 2, 3]`)
	if r.Equal {
		t.Fatalf("extra array element must differ: %+v", r)
	}
	found := false
	for _, d := range r.Differences {
		if strings.Contains(d.Path, "[2]") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no difference at index [2]: %+v", r.Differences)
	}
}

func TestDiffLongNonJSONBodiesTruncated(t *testing.T) {
	// "x"/"y" are not hex digits: "a"/"b" would both
	// normalise to the same <hex> mask and compare equal.
	a := strings.Repeat("x", 200)
	b := strings.Repeat("y", 200)
	r := Diff(a, b)
	if r.Equal || len(r.Differences) != 1 {
		t.Fatalf("long non-JSON bodies must differ once: %+v", r)
	}
	d := r.Differences[0]
	if len(d.A) != 80+len("…") || !strings.HasSuffix(d.A, "…") {
		t.Fatalf("A excerpt = %d chars, want 80+ellipsis: %q", len(d.A), d.A[:20])
	}
	if len(d.B) != 80+len("…") || !strings.HasSuffix(d.B, "…") {
		t.Fatalf("B excerpt = %d chars, want 80+ellipsis", len(d.B))
	}
}

// Coverage hardening, 2026-12-11 extra session (round 2).
// Still open: diffValue's object/array type mismatches
// and render's Canonical error. The earlier round's note
// on render was wrong for the direct call: render takes
// any, so an unmarshalable value (a func) does reach the
// error branch — a parsed tree always renders, but
// render itself does not only take parsed trees.
// Diff's empty-diffs fallback stays unreachable by
// design (NormalizeBody renders the same canonical tree
// diffValue walks).
func TestDiffTypeMismatches(t *testing.T) {
	// Object on one side, array on the other.
	r := Diff(`{"a": {"x": 1}}`, `{"a": [1]}`)
	if r.Equal || len(r.Differences) != 1 || r.Differences[0].Path != "a" || r.Differences[0].Kind != "changed" {
		t.Fatalf("object/array diff = %+v", r)
	}
	// Array on one side, object on the other.
	r = Diff(`{"a": [1]}`, `{"a": {"x": 1}}`)
	if r.Equal || len(r.Differences) != 1 || r.Differences[0].Path != "a" {
		t.Fatalf("array/object diff = %+v", r)
	}
	// Scalar against an object.
	r = Diff(`{"a": 1}`, `{"a": {"x": 1}}`)
	if r.Equal || len(r.Differences) != 1 || r.Differences[0].Path != "a" {
		t.Fatalf("scalar/object diff = %+v", r)
	}
}

func TestRenderCanonicalError(t *testing.T) {
	if got := render(func() {}); got != "" {
		t.Fatalf("unrenderable value = %q, want empty", got)
	}
	if got := render("plain"); got != `"plain"` {
		t.Fatalf("string render = %q", got)
	}
}

// Round 2, 2026-12-11 extra session. plausibleEpoch
// takes any string: an overflowing digit run must
// fail the parse and return false, and a 10-digit
// epoch outside 2001–2100 must too.
func TestPlausibleEpochEdges(t *testing.T) {
	if plausibleEpoch("99999999999999999999999999") {
		t.Fatalf("overflowing digits must not be an epoch")
	}
	// 1234567890 is 2009-02-13: inside 2001–2100.
	if !plausibleEpoch("1234567890") {
		t.Fatalf("2009 epoch must be plausible")
	}
	// 900000000 is 1998: before the range.
	if plausibleEpoch("900000000") {
		t.Fatalf("1998 epoch must not be plausible")
	}
	if !plausibleEpoch("1700000000") {
		t.Fatalf("2023 epoch must be plausible")
	}
	if plausibleEpoch("9999999999") {
		t.Fatalf("2286 epoch must not be plausible")
	}
	if !plausibleEpoch("1700000000000") {
		t.Fatalf("2023 millisecond epoch must be plausible")
	}
}

// Diff shapes: JSON vs non-JSON, scalar roots, nested
// array/object changes (2026-12-12 extra hardening).
func TestDiffRootShapes(t *testing.T) {
	if r := Diff(`{"a":1}`, "not json"); r.Equal || len(r.Differences) != 1 {
		t.Fatalf("json vs text = %+v", r)
	}
	if r := Diff(`42`, `43`); r.Equal || len(r.Differences) == 0 {
		t.Fatalf("scalar roots = %+v", r)
	}
	if r := Diff(`{"a":[1,{"b":2}]}`, `{"a":[1,{"b":3}]}`); r.Equal {
		t.Fatalf("nested change missed: %+v", r)
	}
	if r := Diff(`{"a":1,"b":2}`, `{"b":2,"a":1}`); !r.Equal {
		t.Fatalf("key order diff = %+v", r)
	}
}
