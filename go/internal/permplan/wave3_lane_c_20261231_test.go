package permplan

// Wave3 lane C adversarial (2026-12-31): camelCase
// mutating GET actions makeAdmin / unarchive / reopen /
// unpin classified as reads while setAdmin / archive /
// close / pin and sibling un- reversals were writes.

import "testing"

func TestWave3LaneCMutatingVerbGaps(t *testing.T) {
	for _, p := range []string{
		"/api/users/{id}/makeAdmin",
		"/api/notes/{id}/unarchive",
		"/api/tickets/{id}/reopen",
		"/api/notes/{id}/unpin",
		"/api/users/{id}/unblock",
		"/api/notes/{id}/unflag",
		"/api/notes/{id}/unstar",
		"/api/notes/{id}/unshare",
		"/api/tasks/{id}/unassign",
		"/api/notes/{id}/make-public",
		"/api/things/{id}/reactivate",
		"/api/things/{id}/reinstate",
		"/api/things/{id}/provision",
		"/api/things/{id}/resend",
		"/api/things/{id}/restart",
		"/api/things/{id}/shutdown",
		"/api/things/{id}/reboot",
		"/api/things/{id}/rename",
		"/api/things/{id}/enroll",
		"/api/things/{id}/unenroll",
		"/api/things/{id}/dispatch",
		"/api/things/{id}/disconnect",
		"/api/things/{id}/attach",
		"/api/things/{id}/rollback",
		"/api/things/{id}/authorize",
	} {
		class, _, supported := Classify("GET", p)
		if !supported || class == "read" {
			t.Errorf("GET %s class=%s supported=%v, want write/delete", p, class, supported)
		}
	}
	// Genuine reads stay reads.
	for _, p := range []string{
		"/api/notes/{id}/download",
		"/api/notes/{id}/exportData",
		"/api/notes/{id}",
	} {
		if class, _, _ := Classify("GET", p); class != "read" {
			t.Errorf("GET %s class=%s, want read", p, class)
		}
	}
}
