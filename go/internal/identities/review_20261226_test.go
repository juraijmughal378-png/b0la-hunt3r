package identities

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func r26Entry(label string, headers, cookies map[any]any) map[any]any {
	e := map[any]any{"label": label}
	if headers != nil {
		e["auth_headers"] = headers
	}
	if cookies != nil {
		e["cookies"] = cookies
	}
	return e
}

func r26Parse(entries ...map[any]any) ([]models.Identity, error) {
	list := make([]any, len(entries))
	for i, e := range entries {
		list[i] = e
	}
	return ParseIdentities(map[any]any{"identities": list})
}

// A secret embedded after a benign word in the label must not
// ride into errors: safeLabel only checked the label prefix.
func TestReview20261226EmbeddedSecretInLabelRedacted(t *testing.T) {
	secret := "ghp_1234567890abcdefghij"
	for _, label := range []string{
		"alice " + secret,
		"alice Bearer abcdef1234567890XYZ",
		"alice eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
	} {
		_, err := r26Parse(
			r26Entry(label, nil, nil),
			r26Entry("bob", map[any]any{"Authorization": "Bearer bob-token-1"}, nil),
		)
		if err == nil {
			t.Fatalf("label %q: want no-auth error", label)
		}
		for _, frag := range []string{secret, "abcdef1234567890XYZ", "eyJhbGciOiJIUzI1NiJ9"} {
			if strings.Contains(err.Error(), frag) {
				t.Fatalf("label %q: error leaks %q: %v", label, frag, err)
			}
		}
	}
}

// A credential pasted into header-name position must not be
// echoed by the empty-value / smuggling errors.
func TestReview20261226SecretHeaderNameNotEchoed(t *testing.T) {
	secret := "ghp_1234567890abcdefghij"
	for _, val := range []string{"", "x\ny"} {
		_, err := r26Parse(
			r26Entry("alice", map[any]any{secret: val}, nil),
			r26Entry("bob", map[any]any{"Authorization": "Bearer bob-token-1"}, nil),
		)
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("value %q: err = %v, want refusal without the secret name", val, err)
		}
	}
}

// Squared / ligature / Armenian-homoglyph spellings of another
// label must collide (or be refused), not load as a twin.
func TestReview20261226StyledLabelTwinsRefused(t *testing.T) {
	pairs := [][2]string{
		{"alice", "\U0001f170lice"}, // negative squared A
		{"alice", "\U0001f130lice"}, // squared A
		{"aff", "a\ufb00"},          // ff ligature
		{"bob", "b\u0585b"},         // Armenian oh for o
		{"nina", "\u0578ina"},       // Armenian vo for n
	}
	for _, p := range pairs {
		_, err := r26Parse(
			r26Entry(p[0], map[any]any{"Authorization": "Bearer token-a-1"}, nil),
			r26Entry(p[1], map[any]any{"Authorization": "Bearer token-b-2"}, nil),
		)
		if err == nil {
			t.Fatalf("labels %q / %q loaded as distinct identities", p[0], p[1])
		}
	}
	// Hand-built twins must also fail CheckFunctionRoles'
	// same-identity check.
	admin := models.Identity{Label: "alice", Role: "admin",
		AuthHeaders: map[string]string{"Authorization": "Bearer token-a-1"}}
	low := models.Identity{Label: "\U0001f170lice", Role: "user",
		AuthHeaders: map[string]string{"Authorization": "Bearer token-b-2"}}
	if err := CheckFunctionRoles(admin, low); err == nil {
		t.Fatal("CheckFunctionRoles accepted squared-letter twin as a different identity")
	}
}

// The same credential under a refresh/access cookie or an
// X-Sid header is one principal, however it is carried.
func TestReview20261226RefreshAndSidCarriersArePrincipal(t *testing.T) {
	shared := "shared-credential-value-1"
	cases := []struct {
		name string
		a, b map[any]any
	}{
		{"refresh cookie vs session cookie",
			r26Entry("alice", nil, map[any]any{"refresh": shared, "theme": "dark"}),
			r26Entry("bob", nil, map[any]any{"session": shared, "theme": "light"})},
		{"access cookie vs bearer",
			r26Entry("alice", nil, map[any]any{"access": shared, "theme": "dark"}),
			r26Entry("bob", map[any]any{"Authorization": "Bearer " + shared}, nil)},
		{"x-sid header vs session cookie",
			r26Entry("alice", map[any]any{"X-Sid": shared, "X-Trace": "1"}, nil),
			r26Entry("bob", nil, map[any]any{"session": shared, "theme": "light"})},
	}
	for _, tc := range cases {
		if _, err := r26Parse(tc.a, tc.b); err == nil {
			t.Fatalf("%s: same credential loaded as two identities", tc.name)
		}
	}
}

// A FIFO (or other non-regular file) as the identities path
// must be refused promptly, not block the loader forever; a
// credential-shaped path component must not echo into errors.
func TestReview20261226LoadRefusesFIFOAndRedactsPath(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "ids.yaml")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := LoadIdentities(fifo)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("LoadIdentities(FIFO) succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("LoadIdentities(FIFO) blocked")
	}

	secret := "ghp_1234567890abcdefghij"
	_, err := LoadIdentities(filepath.Join(dir, secret, "ids.yaml"))
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("missing-file error = %v, want refusal without the secret path component", err)
	}
}

// Positive control: ordinary identities still load, and a
// shared app API key beside distinct sessions stays allowed.
func TestReview20261226NormalLoadStillWorks(t *testing.T) {
	ids, err := r26Parse(
		r26Entry("alice", map[any]any{"Authorization": "Bearer token-a-1", "X-Api-Key": "app-key"}, nil),
		r26Entry("bob", nil, map[any]any{"session": "sess-b-2", "theme": "dark"}),
	)
	if err != nil || len(ids) != 2 {
		t.Fatalf("normal load = %v, %v", ids, err)
	}
	// And from a real file.
	p := filepath.Join(t.TempDir(), "ids.yaml")
	doc := "identities:\n  - label: alice\n    auth_headers:\n      Authorization: \"Bearer token-a-1\"\n  - label: bob\n    cookies:\n      session: sess-b-2\n"
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	if ids, err := LoadIdentities(p); err != nil || len(ids) != 2 {
		t.Fatalf("file load = %v, %v", ids, err)
	}
}
