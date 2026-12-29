package headerpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: a Permissions-Policy (or legacy
// Feature-Policy) header recorded with a known-empty
// value — whitespace or separators only — restricts
// nothing, but its mere presence suppressed the
// permissions_policy_missing verdict.
func TestLaneKEmptyPermissionsPolicy20261229(t *testing.T) {
	for _, h := range []models.HeaderRecord{
		{Name: "permissions-policy", Present: true, Value: " "},
		{Name: "permissions-policy", Present: true, Value: ","},
		{Name: "feature-policy", Present: true, Value: " ; "},
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/account", Status: 200,
			ResponseHeaders: []models.HeaderRecord{h},
		}})
		found := false
		for _, e := range es {
			if e.Verdict == VerdictPermissionsMissing {
				found = true
			}
		}
		if !found {
			t.Errorf("header %q=%q: got %v, want %s", h.Name, h.Value, es, VerdictPermissionsMissing)
		}
	}
	// Positive controls: a real directive suppresses the
	// verdict, and a present header whose value was not
	// recorded (dropped at capture) stays unjudgeable.
	for _, h := range []models.HeaderRecord{
		{Name: "permissions-policy", Present: true, Value: "camera=()"},
		{Name: "permissions-policy", Present: true, Value: ""},
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/account", Status: 200,
			ResponseHeaders: []models.HeaderRecord{h},
		}})
		for _, e := range es {
			if e.Verdict == VerdictPermissionsMissing {
				t.Errorf("header %q=%q: got %v, want no %s", h.Name, h.Value, es, VerdictPermissionsMissing)
			}
		}
	}
}
