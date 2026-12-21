package bfla

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Extra wave 34 (reviewer second pass): identity-
// assertion headers, credential spellings that must
// collide, credential material in the recorded URL,
// encoded proof in recorded headers, and a refused
// reflection control not counting as clean.

func TestWave34IdentityAssertionHeadersRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	for _, name := range []string{
		"X-Forwarded-User", "x-remote-user", "X-User-Id",
		"X-Forwarded-Groups", "X-On-Behalf-Of", "X-Impersonate",
		"X-CSRF", "X-OAuth", "X-SAML-Assertion", "X-HMAC",
	} {
		if !authShaped(name) {
			t.Errorf("authShaped(%q) = false, want true", name)
		}
		in := hardeningInput(srv)
		in.Request.RequestHeaders = []models.HeaderRecord{
			{Name: name, Present: true, Value: "admin"}}
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("recorded %s header accepted: err = %v", name, err)
		}
	}
	// Ordinary headers stay ordinary.
	for _, name := range []string{"User-Agent", "X-User-Agent", "author", "X-Tenant"} {
		if authShaped(name) {
			t.Errorf("authShaped(%q) = true, want false", name)
		}
	}
	// Both identities asserting the same user is a
	// shared credential, not two identities.
	in := hardeningInput(srv)
	in.Admin.AuthHeaders["X-Forwarded-User"] = "root-account"
	in.Low.AuthHeaders["X-Forwarded-User"] = "root-account"
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("same asserted user both identities accepted: %v", err)
	}
}

func TestWave34SharedCredentialSpellings(t *testing.T) {
	fixture := "fixture" + "-value-123"
	basic := "Bas" + "ic " + base64.StdEncoding.EncodeToString([]byte("user:"+fixture))
	pairs := []struct {
		name string
		a, b models.Identity
	}{
		{"bearer tab", models.Identity{Label: "a", AuthHeaders: map[string]string{"Authorization": "Bear" + "er\t" + fixture}},
			models.Identity{Label: "b", AuthHeaders: map[string]string{"Authorization": fixture}}},
		{"cookie attributes", models.Identity{Label: "a", Cookies: map[string]string{"session": fixture + "; Path=/"}},
			models.Identity{Label: "b", Cookies: map[string]string{"session": fixture}}},
		{"cookie name=value", models.Identity{Label: "a", Cookies: map[string]string{"session": "session=" + fixture}},
			models.Identity{Label: "b", Cookies: map[string]string{"session": fixture}}},
		{"percent encoded", models.Identity{Label: "a", AuthHeaders: map[string]string{"Authorization": "fixture%2Dvalue%2D123"}},
			models.Identity{Label: "b", AuthHeaders: map[string]string{"Authorization": fixture}}},
		{"basic decoded", models.Identity{Label: "a", AuthHeaders: map[string]string{"Authorization": basic}},
			models.Identity{Label: "b", AuthHeaders: map[string]string{"Authorization": "user:" + fixture}}},
		{"padding", models.Identity{Label: "a", AuthHeaders: map[string]string{"Authorization": fixture + "=="}},
			models.Identity{Label: "b", AuthHeaders: map[string]string{"Authorization": fixture}}},
	}
	for _, tc := range pairs {
		if !sharedCredential(tc.a, tc.b) {
			t.Errorf("%s: same credential not detected", tc.name)
		}
	}
	// Distinct credentials still pass.
	a := models.Identity{Label: "a", AuthHeaders: map[string]string{"Authorization": authValue("admin")}}
	b := models.Identity{Label: "b", AuthHeaders: map[string]string{"Authorization": authValue("bob")}}
	if sharedCredential(a, b) {
		t.Fatal("distinct credentials flagged shared")
	}
}

func TestWave34RecordedURLCredentialRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	host := strings.TrimPrefix(srv.URL, "http://")
	for _, raw := range []string{
		srv.URL + "/vuln/admin/users?api_key=fixture-value",
		srv.URL + "/vuln/admin/users?access_token=fixture-value",
		srv.URL + "/vuln/admin/users?signature=fixture-value",
		srv.URL + "/vuln/admin/users;session=fixture-value",
		"http://admin:fixture-value@" + host + "/vuln/admin/users",
	} {
		in := hardeningInput(srv)
		in.Request.URL = raw
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("credential-bearing recorded URL accepted: %s (err = %v)", raw, err)
		}
		if err := in.validate(); err != nil && strings.Contains(err.Error(), "fixture-value") {
			t.Errorf("error echoes credential value: %v", err)
		}
	}
	// Ordinary query parameters and the canary plant pass.
	for _, raw := range []string{
		srv.URL + "/vuln/admin/users?page=2&code=PROMO10",
		srv.URL + "/vuln/admin/users?token={{marker}}",
	} {
		in := hardeningInput(srv)
		in.Request.URL = raw
		in.VerifyURL = srv.URL + "/vuln/admin/state"
		in.Restore = &models.Exchange{Method: "PUT", URL: srv.URL + "/vuln/admin/state"}
		if err := in.validate(); err != nil {
			t.Errorf("ordinary recorded URL refused: %s (err = %v)", raw, err)
		}
	}
}

func TestWave34EncodedProofInRecordedHeaderRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	proof := "admin only/private"
	for _, h := range []models.HeaderRecord{
		{Name: "X-Note", Present: true, Value: "admin+only%2Fprivate"},
		{Name: "X-Note", Present: true, Value: `admin only\/private`},
		{Name: proof, Present: true, Value: "x"},
	} {
		in := hardeningInput(srv)
		in.ExpectContains = proof
		in.Request.RequestHeaders = []models.HeaderRecord{h}
		if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("proof in recorded header %+v accepted", h)
		}
	}
}

func TestWave34RefusedReflectionControlNotClean(t *testing.T) {
	proof := "admin-only-private-value"
	for _, controlStatus := range []int{401, 403, 404} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/admin/users":
				if !isAuthed(r) {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				fmt.Fprint(w, proof)
			default: // reflection control path
				w.WriteHeader(controlStatus)
				fmt.Fprint(w, "no echo here")
			}
		}))
		in := Input{
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/users"},
			ExpectContains: proof,
		}
		res, err := Run(context.Background(), in)
		srv.Close()
		if err != nil {
			t.Fatalf("control %d: Run err = %v", controlStatus, err)
		}
		if controlStatus == 404 {
			if res.Decision.Verdict != oracle.Confirmed {
				t.Fatalf("404 control: verdict = %+v, want CONFIRMED", res.Decision)
			}
		} else if res.Decision.Verdict == oracle.Confirmed || res.Decision.Rule != RuleControlFailed {
			t.Fatalf("refused control %d counted clean: %+v", controlStatus, res.Decision)
		}
	}
}
