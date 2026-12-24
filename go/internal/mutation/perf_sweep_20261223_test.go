package mutation

import "testing"

// Perf sweep 2026-12-23: numericEqual's plain-integer
// fast path must agree with the big.Rat comparison it
// replaces, including leading zeros, signed zero and
// the non-integer spellings that still take the Rat path.
func TestPerfSweepNumericEqualFastPath(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		{"42", "42", true},
		{"042", "42", true},
		{"42", "0042", true},
		{"-0", "0", true},
		{"0", "-000", true},
		{"-42", "-042", true},
		{"42", "-42", false},
		{"420", "42", false},
		{"123456789012345678901234567890", "123456789012345678901234567890", true},
		{"123456789012345678901234567890", "123456789012345678901234567891", false},
		// Non-integer spellings still compare by value.
		{"42.0", "42", true},
		{"4.2e1", "42", true},
		{"42", "42.0", true},
		{"42.5", "42", false},
		// b must be loose-numeric whatever a says.
		{"42", "42/1", false},
		{"x", "42", false},
		{"", "42", false},
		{"-", "0", false},
	} {
		if got := numericEqual(tc.a, tc.b); got != tc.want {
			t.Errorf("numericEqual(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

// The mayContainOverrideCarrier gate's "_override" arm
// must still admit every carrier spelling (it may admit
// more; it must never skip a real carrier).
func TestPerfSweepOverrideGateAdmitsCarriers(t *testing.T) {
	for _, s := range []string{
		`{"_method":"PUT"}`,
		`{"method_override":"PUT"}`,
		`{"METHOD_OVERRIDE":"PUT"}`,
		`_method=PUT`,
		`method_override=PUT`,
		`%6dethod_override=PUT`,
		`method%5foverride=PUT`,
		`{"method\u005foverride":"PUT"}`,
		`<method_override>PUT</method_override>`,
		`name="_method"`,
	} {
		if !mayContainOverrideCarrier(s) {
			t.Errorf("mayContainOverrideCarrier(%q) = false, carrier would be skipped", s)
		}
	}
	if mayContainOverrideCarrier(`{"items":[{"id":1,"title":"post number one"}]}`) {
		t.Error("plain large-body fixture admitted by the gate")
	}
}
