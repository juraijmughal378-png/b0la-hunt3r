package bfla

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Hardening wave 17 (2026-12-16): validate() must refuse
// FP-manufacturing shapes before any traffic.

func hardeningInput(srv *httptest.Server) Input {
	return Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "GET", URL: srv.URL + "/vuln/admin/users"},
		ExpectContains: "admin-only-private-value",
	}
}

func TestHardeningIdenticalCredentialsRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := hardeningInput(srv)
	in.Low.AuthHeaders = map[string]string{"authorization": authValue("admin")}
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("same credential both identities: err = %v", err)
	}
	in = hardeningInput(srv)
	in.Admin.Cookies = map[string]string{"session": "shared-session-value"}
	in.Low.Cookies = map[string]string{"session": "shared-session-value"}
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("same session cookie both identities: err = %v", err)
	}
	// A shared non-auth header is not a credential collision.
	in = hardeningInput(srv)
	in.Admin.AuthHeaders["X-Tenant"] = "acme"
	in.Low.AuthHeaders["X-Tenant"] = "acme"
	if err := in.validate(); err != nil {
		t.Fatalf("shared tenant header refused: %v", err)
	}
}

func TestHardeningRestoreValidation(t *testing.T) {
	_, srv, _, _ := setup(t)
	base := func() Input {
		in := hardeningInput(srv)
		in.VerifyURL = srv.URL + "/vuln/admin/state"
		in.Restore = &models.Exchange{Method: "PUT", URL: srv.URL + "/vuln/admin/state"}
		return in
	}
	in := base()
	in.Restore.RequestHeaders = []models.HeaderRecord{
		{Name: "Authorization", Present: true, Value: authValue("admin")}}
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("auth-shaped restore header accepted: %v", err)
	}
	in = base()
	in.Restore.Method = "TRACE"
	if err := in.validate(); err == nil {
		t.Fatalf("unsupported restore method accepted")
	}
	in = base()
	in.Restore.URL = "  "
	if err := in.validate(); err == nil {
		t.Fatalf("empty restore URL accepted")
	}
}

func TestHardeningAuthShapedBoundaries(t *testing.T) {
	for _, name := range []string{"x_api_key", "api_key", "x-password", "x-credential", "bearer"} {
		if !authShaped(name) {
			t.Errorf("authShaped(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"author", "x-author-id", "secretary"} {
		if authShaped(name) {
			t.Errorf("authShaped(%q) = true, want false", name)
		}
	}
}

func TestHardeningProofReflectionShapesRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	proof := "admin-only/private value"
	in := hardeningInput(srv)
	in.ExpectContains = proof
	in.Request.URL = srv.URL + "/vuln/admin/users?next=admin-only%2Fprivate+value"
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("percent-encoded proof in URL accepted: %v", err)
	}
	in = hardeningInput(srv)
	in.Request.RequestHeaders = []models.HeaderRecord{
		{Name: "X-Note", Present: true, Value: in.ExpectContains}}
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("proof in recorded header accepted: %v", err)
	}
}

func TestHardeningShortUnicodeProofAndLabelShapes(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := hardeningInput(srv)
	in.ExpectContains = "\u79d8\u5bc6\u8ba1\u5212" // 4 runes, 12 bytes
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("4-rune proof accepted on byte length: %v", err)
	}
	in = hardeningInput(srv)
	in.Low.Label = " unauthenticated "
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("padded reserved label accepted: %v", err)
	}
	in = hardeningInput(srv)
	in.Admin.Label = "admin\nforged"
	if err := in.validate(); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("control-char label accepted: %v", err)
	}
}

func TestHardeningTraceRedactsProofEverywhere(t *testing.T) {
	proof := "admin-only-private-value"
	p := &probe{res: Result{RedactValues: []string{proof}}}
	res := replay.Result{
		Exchange:     models.Exchange{Status: 200},
		TransportErr: "dial failed for " + proof,
		Trace: replay.Trace{Method: "GET", URL: "http://127.0.0.1/x",
			RequestHeaders: map[string]string{"X-Note": proof}},
	}
	trace := p.traceOf(res)
	if strings.Contains(trace, proof) {
		t.Fatalf("trace leaked proof value:\n%s", trace)
	}
}
