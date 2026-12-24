package identities

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Adversarial hardening, 2026-12-19. Focus: credential
// leakage in errors/output, duplicate/case-variant
// labels, same-credential identities, role handling.
// Each refusal below was first probed against the
// loader as-is; the ones that loaded cleanly were real
// fail-open bugs, fixed minimally in identities.go.

const h19Canary = "H19-CANARY-SECRET-4d81"

func h19Entry(label string, headers map[any]any) map[any]any {
	return map[any]any{"label": label, "auth_headers": headers}
}

func h19Parse(t *testing.T, entries ...map[any]any) ([]models.Identity, error) {
	t.Helper()
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	return ParseIdentities(map[any]any{"identities": list})
}

func h19NoLeak(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if strings.Contains(err.Error(), h19Canary) {
		t.Fatalf("error leaks credential value: %q", err.Error())
	}
}

// Two identities carrying the same credential are one
// principal wearing two labels: a cross-identity replay
// between them reaches the owner's own data, which the
// oracle would read as a confirmed BOLA. Refuse at load.
func TestH19SameCredentialIdentitiesRefused(t *testing.T) {
	cases := map[string][]map[any]any{
		"identical Authorization": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + h19Canary}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer " + h19Canary}),
		},
		"header name case variant": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + h19Canary}),
			h19Entry("bob", map[any]any{"authorization": "Bearer " + h19Canary}),
		},
		"scheme case and spacing variant": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + h19Canary}),
			h19Entry("bob", map[any]any{"Authorization": "bearer  " + h19Canary + " "}),
		},
		"same token plus extra header (subset)": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + h19Canary}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer " + h19Canary, "X-Trace": "1"}),
		},
		"shared Authorization, other headers differ": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + h19Canary, "X-Api-Key": "app-a"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer " + h19Canary, "X-Api-Key": "app-b"}),
		},
		"identical cookies": {
			{"label": "alice", "cookies": map[any]any{"session": h19Canary}},
			{"label": "bob", "cookies": map[any]any{"session": h19Canary}},
		},
		"same cookie plus extra cookie (subset)": {
			{"label": "alice", "cookies": map[any]any{"session": h19Canary}},
			{"label": "bob", "cookies": map[any]any{"session": h19Canary, "theme": "dark"}},
		},
		"third identity duplicates first": {
			h19Entry("alice", map[any]any{"Authorization": "Bearer " + h19Canary}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer other-token"}),
			h19Entry("carol", map[any]any{"Authorization": "Bearer " + h19Canary}),
		},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			ids, err := h19Parse(t, entries...)
			if ids != nil {
				t.Fatalf("ids = %v, want nil on error", ids)
			}
			h19NoLeak(t, err)
			assertConfigError(t, err, "same")
		})
	}

	// Same refusal through the file loader.
	_, err := LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_headers:
      Authorization: "Bearer `+h19Canary+`"
  - label: bob
    auth_headers:
      Authorization: "Bearer `+h19Canary+`"
`))
	h19NoLeak(t, err)
}

// Sharing a non-principal header while the principal
// credential differs is a legitimate shape (one app API
// key, two user sessions) and must keep loading.
func TestH19SharedNonPrincipalHeaderAllowed(t *testing.T) {
	ids, err := h19Parse(t,
		h19Entry("alice", map[any]any{"Authorization": "Bearer token-a", "X-Api-Key": "shared-app-key"}),
		h19Entry("bob", map[any]any{"Authorization": "Bearer token-b", "X-Api-Key": "shared-app-key"}),
	)
	if err != nil || len(ids) != 2 {
		t.Fatalf("shared app key + distinct sessions: ids=%v err=%v", ids, err)
	}
	// Distinct cookie sessions sharing a preference cookie.
	ids, err = h19Parse(t,
		map[any]any{"label": "alice", "cookies": map[any]any{"session": "sess-a", "theme": "dark"}},
		map[any]any{"label": "bob", "cookies": map[any]any{"session": "sess-b", "theme": "dark"}},
	)
	if err != nil || len(ids) != 2 {
		t.Fatalf("shared preference cookie: ids=%v err=%v", ids, err)
	}
}

// A case-variant field name ('Role:') was silently
// ignored — the typo guard treated it as known while
// parseRole only reads 'role' — so declared role
// enforcement failed open. Refuse it loudly instead.
func TestH19CaseVariantFieldNamesRefused(t *testing.T) {
	for _, key := range []string{"Role", "ROLE", "rOle"} {
		entry := h19Entry("alice", map[any]any{"Authorization": "Bearer token-a"})
		entry[key] = "admin"
		_, err := h19Parse(t, entry,
			h19Entry("bob", map[any]any{"Authorization": "Bearer token-b"}))
		if err == nil {
			t.Fatalf("field %q accepted and ignored, want refusal", key)
		}
		if !strings.Contains(err.Error(), "role") {
			t.Fatalf("field %q error = %v, want it to name the correct field", key, err)
		}
	}
	// Through YAML too, where an operator would write it.
	_, err := LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    Role: admin
    auth_headers:
      Authorization: "Bearer token-a"
  - label: bob
    auth_headers:
      Authorization: "Bearer token-b"
`))
	if err == nil {
		t.Fatal("YAML 'Role:' accepted and ignored, want refusal")
	}
}

// CheckFunctionRoles must not trust that callers built
// identities through the loader: a low-privilege role
// spelled 'ADMIN' or ' admin ', an unknown declared
// role, or the same identity on both sides all passed
// before. Normalise, then enforce; refuse unknowns.
func TestH19CheckFunctionRolesHardened(t *testing.T) {
	id := func(label, role string) models.Identity {
		// Distinct fake material per label: material-less
		// hand-built identities are refused before traffic.
		return models.Identity{Label: label, Role: role,
			AuthHeaders: map[string]string{"Authorization": "Bearer fixture-" + label}}
	}
	refused := []struct {
		name       string
		admin, low models.Identity
	}{
		{"low ADMIN upper", id("admin", "admin"), id("bob", "ADMIN")},
		{"low admin padded", id("admin", "admin"), id("bob", " admin ")},
		{"low unknown role", id("admin", "admin"), id("bob", "superuser")},
		{"admin unknown role", id("alice", "superuser"), id("bob", "user")},
		{"same label both sides", id("same", "admin"), id("same", "user")},
		{"same label case variant", id("Admin", "admin"), id("admin", "user")},
		{"same label padded", id(" admin ", "admin"), id("admin", "user")},
	}
	for _, tc := range refused {
		if err := CheckFunctionRoles(tc.admin, tc.low); err == nil {
			t.Errorf("%s: allowed, want refusal", tc.name)
		}
	}
	// Normalised spellings of legitimate pairings pass.
	for _, tc := range []struct{ admin, low models.Identity }{
		{id("admin", " Admin "), id("bob", "USER")},
		{id("admin", "admin"), id("bob", "anonymous")},
		{id("admin", ""), id("bob", "")},
	} {
		if err := CheckFunctionRoles(tc.admin, tc.low); err != nil {
			t.Errorf("admin %q/%q low %q/%q: unexpected refusal %v",
				tc.admin.Label, tc.admin.Role, tc.low.Label, tc.low.Role, err)
		}
	}
	// A hostile label must not forge log lines through
	// the refusal error, and a token pasted into the
	// role slot must not be echoed back.
	err := CheckFunctionRoles(id("a\nFAKE-LOG-LINE", "user"), id("bob", "user"))
	if err == nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("label newline survived into error: %q", err)
	}
	err = CheckFunctionRoles(id("alice", h19Canary), id("bob", "user"))
	h19NoLeak(t, err)
}

// Error text must never echo a credential value, even
// when the operator pasted it into the wrong slot: the
// role value and duplicate YAML keys were quoted back.
func TestH19ErrorsDoNotEchoMisplacedSecrets(t *testing.T) {
	// Token in the role slot.
	entry := h19Entry("alice", map[any]any{"Authorization": "Bearer token-a"})
	entry["role"] = h19Canary
	_, err := h19Parse(t, entry,
		h19Entry("bob", map[any]any{"Authorization": "Bearer token-b"}))
	h19NoLeak(t, err)
	assertConfigError(t, err, "unknown role")

	// Secret used as a (duplicated) YAML mapping key.
	_, err = LoadIdentities(writeConfig(t, `
identities:
  - label: alice
    auth_headers:
      `+h19Canary+`: one
      `+h19Canary+`: two
  - label: bob
    cookies:
      session: "cookie-b"
`))
	h19NoLeak(t, err)
	assertConfigError(t, err, "duplicate YAML key")

	// Typo-field refusal quotes the field name; a name
	// carrying terminal escapes must come back escaped,
	// not raw.
	entry = h19Entry("alice", map[any]any{"Authorization": "Bearer token-a"})
	entry["role\x1b"] = "admin"
	_, err = h19Parse(t, entry,
		h19Entry("bob", map[any]any{"Authorization": "Bearer token-b"}))
	if err == nil {
		t.Fatal("escape-carrying typo field accepted")
	}
	if strings.Contains(err.Error(), "\x1b") {
		t.Fatalf("raw escape survived into error: %q", err.Error())
	}
}

// Formatting a loaded identity in any fmt verb must not
// surface its auth material (models redacts String and
// GoString; pin that from the loader's side too).
func TestH19LoadedIdentityFormattingRedacted(t *testing.T) {
	ids, err := h19Parse(t,
		map[any]any{"label": "alice", "role": "admin",
			"auth_headers": map[any]any{"Authorization": "Bearer " + h19Canary},
			"cookies":      map[any]any{"session": h19Canary + "-cookie"}},
		h19Entry("bob", map[any]any{"Authorization": "Bearer token-b"}),
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		out := fmt.Sprintf(verb, ids[0])
		if strings.Contains(out, h19Canary) {
			t.Fatalf("fmt %s leaks credential: %s", verb, out)
		}
		out = fmt.Sprintf(verb, ids)
		if strings.Contains(out, h19Canary) {
			t.Fatalf("fmt %s of slice leaks credential: %s", verb, out)
		}
	}
}

// Labels that render identically to another label but
// compare unequal byte-wise — combining-mark (NFD)
// spelling, non-breaking space, fullwidth letters —
// are refused, like control/format characters already
// were. Ordinary precomposed unicode still loads.
func TestH19VisuallyDuplicateLabelShapesRefused(t *testing.T) {
	for _, label := range []string{
		"cafe\u0301",                     // NFD: e + combining acute
		"alice\u00a0bob",                 // NBSP inside the label
		"alice\u2003bob",                 // em space inside the label
		"\uff41\uff4c\uff49\uff43\uff45", // fullwidth "alice"
		"alice\ufe0f",                    // variation selector
	} {
		_, err := h19Parse(t,
			h19Entry(label, map[any]any{"Authorization": "Bearer token-a"}),
			h19Entry("bob", map[any]any{"Authorization": "Bearer token-b"}),
		)
		if err == nil {
			t.Fatalf("label %q accepted, want refusal", label)
		}
	}
	// The visually identical pair cannot coexist.
	if _, err := h19Parse(t,
		h19Entry("caf\u00e9", map[any]any{"Authorization": "Bearer token-a"}),
		h19Entry("cafe\u0301", map[any]any{"Authorization": "Bearer token-b"}),
	); err == nil {
		t.Fatal("NFC/NFD label pair accepted")
	}
	// Precomposed unicode and internal single spaces are fine.
	ids, err := h19Parse(t,
		h19Entry("caf\u00e9 owner", map[any]any{"Authorization": "Bearer token-a"}),
		h19Entry("bob", map[any]any{"Authorization": "Bearer token-b"}),
	)
	if err != nil || len(ids) != 2 {
		t.Fatalf("precomposed unicode label: ids=%v err=%v", ids, err)
	}
	// Whitespace-run variants of one label are duplicates.
	if _, err := h19Parse(t,
		h19Entry("alice bob", map[any]any{"Authorization": "Bearer token-a"}),
		h19Entry("alice  bob", map[any]any{"Authorization": "Bearer token-b"}),
	); err == nil {
		t.Fatal("double-space label variant accepted as distinct")
	}
}
