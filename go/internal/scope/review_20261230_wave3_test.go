package scope

import "testing"

// Wave3 2026-12-30: an explicit deny spelled with the
// trailing root dot names the same DNS host as the plain
// spelling, so it must veto a plain allow (the 2026-12-28
// deny-wins rule), and vice versa. Allow matching stays
// exact-spelling (pinned 2026-12-26).
func TestWave3TrailingDotDenyVetoes(t *testing.T) {
	for _, tc := range []struct {
		hosts  map[string]bool
		target string
	}{
		{map[string]bool{"localhost": true, "localhost.": false},
			"http://localhost/x"},
		{map[string]bool{"localhost.": true, "localhost": false},
			"http://localhost./x"},
		{map[string]bool{"lab.internal": true, "LAB.INTERNAL.": false},
			"https://lab.internal/x"},
	} {
		s := &Scope{AllowedHosts: tc.hosts}
		if _, err := s.Check(tc.target); err == nil {
			t.Errorf("hosts %v approved %q despite root-dot deny",
				tc.hosts, tc.target)
		}
		if _, err := s.Clone().Check(tc.target); err == nil {
			t.Errorf("clone of %v approved %q despite root-dot deny",
				tc.hosts, tc.target)
		}
	}
	// Positive controls: no deny, plain allow still passes;
	// a root-dot deny of a different host does not veto.
	if _, err := NewScope("localhost").Check("http://localhost/x"); err != nil {
		t.Errorf("plain allow refused: %v", err)
	}
	s := &Scope{AllowedHosts: map[string]bool{
		"localhost": true, "other.internal.": false}}
	if _, err := s.Check("http://localhost/x"); err != nil {
		t.Errorf("unrelated root-dot deny vetoed allow: %v", err)
	}
	// Allow matching stays exact-spelling.
	if _, err := NewScope("localhost").Check("http://localhost./x"); err == nil {
		t.Error("plain entry approved root-dot target")
	}
}
