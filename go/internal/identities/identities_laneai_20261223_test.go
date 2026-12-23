package identities

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AI adversarial review, 2026-12-23. Fake credentials only.

const laneAICanary = "LANEAI-FAKE-SECRET-7c21"

// The same session cookie under two labels is one principal even
// when the rest of the auth material differs: the containment
// check alone missed it because neither set contained the other.
func TestLaneAISharedSessionCredentialRefused(t *testing.T) {
	cases := map[string][]map[any]any{
		"same session cookie, different preference cookie": {
			{"label": "alice", "cookies": map[any]any{"session": laneAICanary, "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"session": laneAICanary, "theme": "light"}},
		},
		"session cookie vs Cookie header spelling": {
			{"label": "alice", "cookies": map[any]any{"session": laneAICanary, "theme": "dark"}},
			h19Entry("bob", map[any]any{"Cookie": "theme=light; session=" + laneAICanary}),
		},
		"Cookie header pair order and quoting": {
			h19Entry("alice", map[any]any{"Cookie": "session=\"" + laneAICanary + "\"; theme=dark"}),
			h19Entry("bob", map[any]any{"Cookie": "theme=light;session=" + laneAICanary}),
		},
		"same X-Auth-Token header, different api keys": {
			h19Entry("alice", map[any]any{"X-Auth-Token": laneAICanary, "X-Api-Key": "app-a"}),
			h19Entry("bob", map[any]any{"x-auth-token": laneAICanary, "X-Api-Key": "app-b"}),
		},
		"same PHPSESSID cookie, different extras": {
			{"label": "alice", "cookies": map[any]any{"PHPSESSID": laneAICanary, "lang": "en"}},
			{"label": "bob", "cookies": map[any]any{"PHPSESSID": laneAICanary, "lang": "ur"}},
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			ids, err := h19Parse(t, entries...)
			if err == nil {
				t.Fatalf("shared session credential loaded as %v, want refusal", ids)
			}
			if strings.Contains(err.Error(), laneAICanary) {
				t.Fatalf("error leaks credential value: %q", err.Error())
			}
		})
	}
	// Distinct session cookies sharing only a preference cookie
	// and an app API key must still load.
	ids, err := h19Parse(t,
		map[any]any{"label": "alice", "cookies": map[any]any{"session": "sess-a", "theme": "dark"}},
		map[any]any{"label": "bob", "cookies": map[any]any{"session": "sess-b", "theme": "dark"}},
	)
	if err != nil || len(ids) != 2 {
		t.Fatalf("distinct sessions + shared preference: ids=%v err=%v", ids, err)
	}
}

// A cookie value carrying ';' is mangled by Go's cookie writer
// (the separator byte is stripped), so the identity would send
// different material than configured; control/format characters
// in any credential value are refused the same way.
func TestLaneAICredentialValueSmugglingRefused(t *testing.T) {
	cases := map[string][]map[any]any{
		"semicolon in cookie value": {
			{"label": "alice", "cookies": map[any]any{"session": "fake; admin=1"}},
			{"label": "bob", "cookies": map[any]any{"session": "sess-b"}},
		},
		"escape in header value": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer fake\x1b[31m"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer sess-b"}),
		},
		"bidi format char in cookie value": {
			{"label": "alice", "cookies": map[any]any{"session": "fake\u202evalue"}},
			{"label": "bob", "cookies": map[any]any{"session": "sess-b"}},
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if ids, err := h19Parse(t, entries...); err == nil {
				t.Fatalf("smuggling value loaded as %v, want refusal", ids)
			}
		})
	}
}

// Auth material parked in a plausible-but-unread field name must
// not be silently ignored while the identity rides on its
// remaining material.
func TestLaneAIUnreadAuthFieldRefused(t *testing.T) {
	for _, field := range []string{"headers", "auth", "credentials", "token", "bearer", "session"} {
		entry := map[any]any{
			"label":   "alice",
			"cookies": map[any]any{"session": "sess-a"},
			field:     laneAICanary,
		}
		_, err := h19Parse(t, entry,
			map[any]any{"label": "bob", "cookies": map[any]any{"session": "sess-b"}})
		if err == nil {
			t.Errorf("field %q silently ignored, want refusal", field)
		} else if strings.Contains(err.Error(), laneAICanary) {
			t.Errorf("field %q error leaks value: %q", field, err.Error())
		}
	}
}

// A homoglyph label renders as another identity's label in
// reports while comparing unequal byte-wise.
func TestLaneAIHomoglyphDuplicateLabelRefused(t *testing.T) {
	_, err := h19Parse(t,
		h19Entry("alice", map[any]any{"Authorization": "Bearer sess-a"}),
		// Cyrillic small letter a in place of Latin a.
		h19Entry("\u0430lice", map[any]any{"Authorization": "Bearer sess-b"}),
	)
	if err == nil {
		t.Fatal("homoglyph duplicate label accepted, want refusal")
	}
}

// CheckFunctionRoles must not trust hand-built identities: the
// same principal on both sides under different labels proves
// nothing, and whitespace-collapsed duplicate labels are the
// same identity.
func TestLaneAICheckFunctionRolesSamePrincipalRefused(t *testing.T) {
	admin := models.Identity{
		Label: "alice", Role: "admin",
		Cookies: map[string]string{"session": laneAICanary, "theme": "dark"},
	}
	low := models.Identity{
		Label: "bob", Role: "user",
		Cookies: map[string]string{"session": laneAICanary, "theme": "light"},
	}
	err := CheckFunctionRoles(admin, low)
	if err == nil {
		t.Fatal("same session cookie on both sides allowed, want refusal")
	}
	if strings.Contains(err.Error(), laneAICanary) {
		t.Fatalf("error leaks credential value: %q", err.Error())
	}
	// Identical non-principal material on both sides is also
	// one principal (containment), even with no session name.
	admin2 := models.Identity{Label: "alice", Role: "admin",
		AuthHeaders: map[string]string{"X-Custom-Auth": laneAICanary}}
	low2 := models.Identity{Label: "bob", Role: "user",
		AuthHeaders: map[string]string{"X-Custom-Auth": laneAICanary, "X-Trace": "1"}}
	if err := CheckFunctionRoles(admin2, low2); err == nil {
		t.Fatal("contained auth material on both sides allowed, want refusal")
	}
	// Whitespace-collapsed duplicate labels.
	a3 := models.Identity{Label: "alice bob", Role: "admin"}
	l3 := models.Identity{Label: "alice  bob", Role: "user"}
	if err := CheckFunctionRoles(a3, l3); err == nil {
		t.Fatal("whitespace-variant duplicate label allowed, want refusal")
	}
	// Distinct principals still pass.
	low.Cookies = map[string]string{"session": "sess-b", "theme": "dark"}
	if err := CheckFunctionRoles(admin, low); err != nil {
		t.Fatalf("distinct principals refused: %v", err)
	}
}
