package bfla

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Declared identity roles are enforced by the probe
// itself, before traffic, so no caller can replay a
// privileged request under a mislabelled pair.
// Undeclared roles stay unenforced (legacy files).

func TestRunRefusesDeclaredRoleMismatchPreTraffic(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name      string
		adminRole string
		lowRole   string
		wantIn    string
	}{
		{"admin declared user", models.RoleUser, models.RoleUser, "not \"admin\""},
		{"admin declared anonymous", models.RoleAnonymous, models.RoleUser, "not \"admin\""},
		{"low declared admin", models.RoleAdmin, models.RoleAdmin, "declared role \"admin\""},
		{"low declared admin, admin undeclared", "", models.RoleAdmin, "declared role \"admin\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(marker, "private-fixture-value")
			srv := httptest.NewServer(l.handler())
			defer srv.Close()
			admin, low := adminIdentity(), lowIdentity()
			admin.Role, low.Role = tc.adminRole, tc.lowRole
			_, err := Run(context.Background(), Input{
				Engine:  engine(false),
				Admin:   admin,
				Low:     low,
				Request: models.Exchange{Method: "GET", URL: srv.URL + "/vuln/admin/users"},
				Marker:  marker,
			})
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("err = %v, want ErrInvalidInput refusal", err)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Fatalf("err = %v, want containing %q", err, tc.wantIn)
			}
			l.mu.Lock()
			hits := l.hits
			l.mu.Unlock()
			if hits != 0 {
				t.Fatalf("lab received %d requests, want 0 (refusal is pre-traffic)", hits)
			}
		})
	}
}
