package scope

import "testing"

// Review 2026-12-28 (wave F): Clone skipped false
// entries and normalised true variants, so an explicit
// deny in canonical spelling lost to an allow in a
// variant spelling — the snapshot widened scope.
func TestReview20261228CloneDenyWins(t *testing.T) {
	for name, hosts := range map[string]map[string]bool{
		"case variant":  {"localhost": false, "LOCALHOST": true},
		"bracket ipv6":  {"::1": false, "[::1]": true},
		"padded allow":  {"localhost": false, " localhost ": true},
		"deny only":     {"localhost": false},
		"allow variant": {"LOCALHOST": true},
	} {
		s := &Scope{AllowedHosts: hosts}
		clone := s.Clone()
		_, err := clone.Check("http://localhost/x")
		if name == "allow variant" {
			if err != nil {
				t.Errorf("%s: clone refused an allowed host: %v", name, err)
			}
			continue
		}
		if name == "bracket ipv6" {
			if _, err := clone.Check("http://[::1]/x"); err == nil {
				t.Errorf("%s: clone resurrected denied host", name)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: clone resurrected denied host", name)
		}
	}

	// Positive control: ordinary clone still approves.
	if _, err := DefaultScope().Clone().Check("http://localhost/x"); err != nil {
		t.Errorf("default clone refused localhost: %v", err)
	}
}
