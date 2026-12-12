package pathnorm

import "testing"

// Coverage hardening (2026-12-12 extra): encoded-
// unreserved detection edges pinned directly.

func TestHasEncodedUnreservedEdges(t *testing.T) {
	cases := map[string]bool{
		"/%61dmin":  true,  // %61 = a
		"/%7euser":  true,  // %7e = ~
		"/%2dthing": true,  // %2d = -
		"/%5fthing": true,  // %5f = _
		"/%30thing": true,  // %30 = 0
		"/%2fadmin": false, // %2f = / is reserved
		"/%zzadmin": false, // not hex
		"/%4":       false, // truncated
		"/admin":    false,
		"/a%2":      false,
		"/%41dmin":  true, // %41 = A, unreserved too
	}
	for path, want := range cases {
		if got := hasEncodedUnreserved(path); got != want {
			t.Fatalf("hasEncodedUnreserved(%q) = %v, want %v", path, got, want)
		}
	}
}
