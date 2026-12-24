package identities

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial review of the Lane AI fixes, 2026-12-23.
// Fake credential assembled at runtime only.

func reviewCanary() string {
	return strings.Join([]string{"REVIEW", "FAKE", "CANARY", "9e27"}, "-")
}

// The same principal value under a different carrier is
// still one principal: keying the check on the whole
// name=value pair let the token ride as a header on one
// label and a cookie on the other.
func TestReviewSamePrincipalValueAcrossCarriersRefused(t *testing.T) {
	canary := reviewCanary()
	cases := map[string][]map[any]any{
		"Authorization vs session cookie": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + canary, "X-Trace": "a"}),
			{"label": "bob", "cookies": map[any]any{"session": canary, "theme": "light"}},
		},
		"bare Authorization vs Bearer": {
			h19Entry("alice", map[any]any{"Authorization": canary, "X-Trace": "a"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer " + canary, "X-Trace": "b"}),
		},
		"Token scheme vs Bearer scheme": {
			h19Entry("alice", map[any]any{"Authorization": "Token " + canary, "X-Trace": "a"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer " + canary, "X-Trace": "b"}),
		},
		"session cookie vs PHPSESSID": {
			{"label": "alice", "cookies": map[any]any{"session": canary, "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"PHPSESSID": canary, "theme": "light"}},
		},
		"Session case variant vs session": {
			{"label": "alice", "cookies": map[any]any{"Session": canary, "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"session": canary, "theme": "light"}},
		},
		"authToken cookie vs refresh_token cookie": {
			{"label": "alice", "cookies": map[any]any{"authToken": canary, "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"refresh_token": canary, "theme": "light"}},
		},
		"prefixed auth cookie vs bare": {
			{"label": "alice", "cookies": map[any]any{"__Secure-auth_token": canary, "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"auth_token": canary, "theme": "light"}},
		},
		"rememberMe cookie": {
			{"label": "alice", "cookies": map[any]any{"rememberMe": canary, "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"session": canary, "theme": "light"}},
		},
		"X-User-Token vs underscore X_Auth_Token": {
			h19Entry("alice", map[any]any{"X-User-Token": canary, "X-Trace": "a"}),
			h19Entry("bob", map[any]any{"X_Auth_Token": canary, "X-Trace": "b"}),
		},
		"cookie attribute tail spelling": {
			{"label": "alice", "cookies": map[any]any{"session": canary + "; Path=/", "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"session": canary, "theme": "light"}},
		},
		"percent-encoded cookie value": {
			{"label": "alice", "cookies": map[any]any{
				"session": strings.Replace(canary, "-", "%2D", 1), "theme": "dark"}},
			{"label": "bob", "cookies": map[any]any{"session": canary, "theme": "light"}},
		},
		"base64 padding variant": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + canary + "==", "X-Trace": "a"}),
			{"label": "bob", "cookies": map[any]any{"session": canary, "theme": "light"}},
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			ids, err := h19Parse(t, entries...)
			if err == nil {
				t.Fatalf("same principal value loaded as %v, want refusal", ids)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaks credential value: %q", err.Error())
			}
		})
	}
}

// Distinct principals sharing only non-principal
// material still load, and one identity carrying its
// own token under two carriers is not a duplicate.
func TestReviewDistinctPrincipalsStillLoad(t *testing.T) {
	canary := reviewCanary()
	ids, err := h19Parse(t,
		map[any]any{
			"label": "alice",
			"auth_headers": map[any]any{
				"Authorization": "Bearer " + canary,
				"X-Api-Key":     "shared-app-key",
				"X-CSRF-Token":  "shared-csrf",
			},
			"cookies": map[any]any{"session": canary, "csrf_token": "shared-csrf", "token_type": "Bearer"},
		},
		map[any]any{
			"label": "bob",
			"auth_headers": map[any]any{
				"Authorization": "Bearer fixture-bob",
				"X-Api-Key":     "shared-app-key",
				"X-CSRF-Token":  "shared-csrf",
			},
			"cookies": map[any]any{"session": "fixture-bob-session", "csrf_token": "shared-csrf", "token_type": "Bearer"},
		},
	)
	if err != nil || len(ids) != 2 {
		t.Fatalf("distinct principals + shared non-principal: ids=%v err=%v", ids, err)
	}
}

// The old per-pair owner cap could be saturated with
// filler identities so a contained pair was never
// compared. Containment is exact at any count, and a
// large legitimate file sharing one app key still loads.
func TestReviewContainmentExactBeyondOwnerCap(t *testing.T) {
	var entries []map[any]any
	for i := 0; i < 128; i++ {
		entries = append(entries, h19Entry(fmt.Sprintf("p%d", i),
			map[any]any{"X-Shared-P": "p", "X-Trace": fmt.Sprint(i)}))
		entries = append(entries, h19Entry(fmt.Sprintf("r%d", i),
			map[any]any{"X-Shared-R": "r", "X-Trace": fmt.Sprint(i)}))
	}
	entries = append(entries,
		h19Entry("container", map[any]any{
			"X-Shared-P": "p", "X-Shared-R": "r", "X-Shared-S": "s"}),
		h19Entry("contained", map[any]any{
			"X-Shared-P": "p", "X-Shared-R": "r"}),
	)
	if ids, err := h19Parse(t, entries...); err == nil {
		t.Fatalf("contained identity past the old cap loaded (%d ids), want refusal", len(ids))
	}

	var legit []map[any]any
	for i := 0; i < 140; i++ {
		legit = append(legit, h19Entry(fmt.Sprintf("user%d", i),
			map[any]any{
				"Authorization": fmt.Sprintf("Bearer fixture-%d", i),
				"X-Api-Key":     "shared-app-key",
			}))
	}
	ids, err := h19Parse(t, legit...)
	if err != nil || len(ids) != 140 {
		t.Fatalf("140 distinct principals sharing an app key: ids=%d err=%v", len(ids), err)
	}
}

// Material carrying no credential is anonymous traffic
// wearing a label.
func TestReviewEmptyCredentialRefused(t *testing.T) {
	cases := map[string][]map[any]any{
		"scheme word alone": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer fixture-bob"}),
		},
		"empty session cookie header": {
			h19Entry("alice", map[any]any{"Cookie": "session="}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer fixture-bob"}),
		},
		"empty session beside an app key": {
			{"label": "alice",
				"auth_headers": map[any]any{"Authorization": "Bearer", "X-Api-Key": "app-a"},
				"cookies":      map[any]any{"theme": "dark"}},
			h19Entry("bob", map[any]any{"Authorization": "Bearer fixture-bob"}),
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if ids, err := h19Parse(t, entries...); err == nil {
				t.Fatalf("empty credential loaded as %v, want refusal", ids)
			}
		})
	}
	// Hand-built sides: empty label or no material.
	real := models.Identity{Label: "bob", Role: "user",
		AuthHeaders: map[string]string{"Authorization": "Bearer fixture-bob"}}
	for name, admin := range map[string]models.Identity{
		"no material":  {Label: "alice", Role: "admin"},
		"empty label":  {Label: "", Role: "admin", AuthHeaders: map[string]string{"Authorization": "Bearer fixture-a"}},
		"empty bearer": {Label: "alice", Role: "admin", AuthHeaders: map[string]string{"Authorization": "Bearer"}},
	} {
		t.Run("CheckFunctionRoles "+name, func(t *testing.T) {
			if err := CheckFunctionRoles(admin, real); err == nil {
				t.Fatal("material-less admin side allowed, want refusal")
			}
		})
	}
}

// Unread auth fields in plural, separator, camelCase
// and compound spellings, plus the YAML merge key.
func TestReviewUnreadAuthFieldSpellingsRefused(t *testing.T) {
	canary := reviewCanary()
	for _, field := range []string{
		"tokens", "api-key", "session_cookie", "authHeader",
		"refresh_token", "client_secret", "cookieHeader",
		"authHeaders", "<<",
	} {
		entry := map[any]any{
			"label":   "alice",
			"cookies": map[any]any{"session": "fixture-a"},
			field:     canary,
		}
		_, err := h19Parse(t, entry,
			map[any]any{"label": "bob", "cookies": map[any]any{"session": "fixture-b"}})
		if err == nil {
			t.Errorf("field %q silently ignored, want refusal", field)
		} else if strings.Contains(err.Error(), canary) {
			t.Errorf("field %q error leaks value: %q", field, err.Error())
		}
	}
}

// Styled-letter labels render as another identity's
// label while comparing unequal byte-wise.
func TestReviewStyledLabelRefused(t *testing.T) {
	for name, label := range map[string]string{
		"math bold":  "\U0001d41a\U0001d425\U0001d422\U0001d41c\U0001d41e",
		"circled":    "\u24d0lice",
		"small caps": "\u1d00lice",
		"dotless i":  "al\u0131ce",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := h19Parse(t,
				h19Entry("alice", map[any]any{"Authorization": "Bearer fixture-a"}),
				h19Entry(label, map[any]any{"Authorization": "Bearer fixture-b"}),
			)
			if err == nil {
				t.Fatalf("styled duplicate label %q accepted, want refusal", label)
			}
		})
	}
	// Long s renders as s.
	if _, err := h19Parse(t,
		h19Entry("alise", map[any]any{"Authorization": "Bearer fixture-a"}),
		h19Entry("ali\u017fe", map[any]any{"Authorization": "Bearer fixture-b"}),
	); err == nil {
		t.Fatal("long-s duplicate label accepted, want refusal")
	}
}

// Bytes Go's cookie writer strips must not disguise
// the configured value.
func TestReviewCredentialValueManglingRefused(t *testing.T) {
	canary := reviewCanary()
	cases := map[string][]map[any]any{
		"non-ASCII in cookie value": {
			{"label": "alice", "cookies": map[any]any{"session": canary + "\u00e9"}},
			{"label": "bob", "cookies": map[any]any{"session": "fixture-b"}},
		},
		"quote in cookie value": {
			{"label": "alice", "cookies": map[any]any{"session": "\"" + canary + "\""}},
			{"label": "bob", "cookies": map[any]any{"session": "fixture-b"}},
		},
		"non-ASCII in header value": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + canary + "\u00e9"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer fixture-b"}),
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			if ids, err := h19Parse(t, entries...); err == nil {
				t.Fatalf("mangled value loaded as %v, want refusal", ids)
			}
		})
	}
}
