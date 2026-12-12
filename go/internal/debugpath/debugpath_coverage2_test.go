package debugpath

import "testing"

// Coverage hardening (2026-12-12 extra): onlyRefused edges.
func TestOnlyRefusedEdges(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatal("empty statuses judged refused-only")
	}
	if !onlyRefused([]int{401, 403}) {
		t.Fatal("401/403 not refused-only")
	}
	if onlyRefused([]int{403, 404}) {
		t.Fatal("404 counted as refusal")
	}
}
