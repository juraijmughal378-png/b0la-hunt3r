package recovery

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.

func TestHardeningIdentityNormalisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" alice ", "POST", "http://lab/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/forgot", 200, "{}"),
		ex("", "POST", "http://lab/forgot", 200, "{}"),
	}))
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
	if e.Verdict != VerdictServed {
		t.Fatalf("verdict = %s, want %s (whitespace fabricated cross-identity)", e.Verdict, VerdictServed)
	}
	// Same identity, one spelling served and the other
	// 404, is not an enumeration split.
	e = only(t, Analyze([]models.Exchange{
		ex(" alice ", "POST", "http://lab/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/forgot", 404, "{}"),
	}))
	if e.Verdict == VerdictEnumerationSplit {
		t.Fatalf("whitespace spelling fabricated enumeration split: %+v", e)
	}
}

func TestHardeningMethodSanitisation(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST\n# forged", "http://lab/forgot", 200, "{}"),
	}))
	if strings.ContainsAny(e.Method, "\n\r#") || strings.Contains(e.Detail(), "\n") {
		t.Fatalf("method injection survived: method=%q detail=%q", e.Method, e.Detail())
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "  ", "http://lab/forgot", 200, "{}"),
	}); len(entries) != 0 {
		t.Fatalf("blank-method entry minted: %+v", entries)
	}
}

func TestHardeningHostSpellingGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/forgot", 200, "{}"),
		ex("alice", "POST", "https://app.example.test:443/forgot", 200, "{}"),
		ex("alice", "POST", "https://app.example.test./forgot", 200, "{}"),
	}))
	if e.Hits != 3 || e.Endpoint != "app.example.test/forgot" {
		t.Fatalf("host spellings split grouping: %+v", e)
	}
}

func TestHardeningShortIDSegmentLeak(t *testing.T) {
	for _, seg := range []string{"abc123", "cust_42", "-123", "u12345", "42.json"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/users/"+seg+"/forgot", 200, "{}"),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Fatalf("segment %q leaked verbatim in endpoint %q", seg, e.Endpoint)
		}
	}
}

func TestHardeningMatrixParameter(t *testing.T) {
	// A matrix parameter on the recovery segment itself
	// must not hide the endpoint, and the session id
	// must never print.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot;jsessionid=zzz999secret", 200, "{}"),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") || strings.Contains(e.Endpoint, "jsessionid") {
		t.Fatalf("matrix parameter leaked: %q", e.Endpoint)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/auth;jsessionid=zzz999secret/forgot", 200, "{}"),
	}))
	if strings.Contains(e.Endpoint, "zzz999secret") {
		t.Fatalf("matrix parameter leaked: %q", e.Endpoint)
	}
}

func TestHardeningPathSpellingGrouping(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/auth/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/Auth/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/./auth/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/x/../auth/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/%61uth/forgot", 200, "{}"),
	}))
	if e.Hits != 5 {
		t.Fatalf("path spellings split grouping: %+v", e)
	}
}

func TestHardeningRecoverySegmentSpellings(t *testing.T) {
	for _, path := range []string{
		"/forgotpassword", "/resetpassword", "/passwordreset",
		"/forgotPassword", "/resetPassword", "/accountrecovery",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab"+path, 200, "{}"),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %d", path, len(entries))
		}
	}
}

func TestHardeningTokenParamVariants(t *testing.T) {
	for _, param := range []string{
		"otp", "reset_code", "verification_code",
		"auth_token", "confirmation_token", "password_reset_token",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/reset?"+param+"=s3cr3t-value-123", 200, "{}"),
		}))
		if e.Verdict != VerdictResetTokenInURL {
			t.Fatalf("param %s: verdict = %s, want %s", param, e.Verdict, VerdictResetTokenInURL)
		}
		if strings.Contains(e.Detail(), "s3cr3t-value") {
			t.Fatalf("param %s: value leaked in detail", param)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, `{"verification_token":"s3cr3t-value-123"}`),
	}))
	if e.Verdict != VerdictResetTokenInResponse {
		t.Fatalf("response verification_token: verdict = %s", e.Verdict)
	}
}

func TestHardeningEmptyTokenValueNotCounted(t *testing.T) {
	for _, rawURL := range []string{
		"http://lab/reset?token=",
		"http://lab/reset?token",
		"http://lab/reset?token=%20",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 200, "{}"),
		}))
		if e.Verdict == VerdictResetTokenInURL || len(e.TokenParams) != 0 {
			t.Fatalf("%s: empty token counted: %+v", rawURL, e)
		}
	}
}

func TestHardeningSemicolonQuerySeparator(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/reset?a=1;token=s3cr3t-value-123", 200, "{}"),
	}))
	if e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("semicolon separator dropped token: %+v", e)
	}
}

func TestHardeningResponseTokenShapes(t *testing.T) {
	// Array-wrapped token value still hands out the secret.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, `{"reset_token":["s3cr3t-value-123"]}`),
	}))
	if e.Verdict != VerdictResetTokenInResponse {
		t.Fatalf("array token: verdict = %s", e.Verdict)
	}
	// Form-encoded response body likewise.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, `reset_token=s3cr3t-value-123&ok=true`),
	}))
	if e.Verdict != VerdictResetTokenInResponse {
		t.Fatalf("form token: verdict = %s", e.Verdict)
	}
	if strings.Contains(e.Detail(), "s3cr3t-value") {
		t.Fatalf("value leaked in detail: %s", e.Detail())
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "POST", Endpoint: "lab/forgot", Verdict: "bogus", Statuses: []int{200}}
	if strings.Contains(e.Detail(), "never served") {
		t.Fatalf("unknown verdict misreported: %q", e.Detail())
	}
}

func TestHardeningFragmentToken(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/reset#token=s3cr3t-value-123", 200, "{}"),
	}))
	if e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("fragment token missed: %+v", e)
	}
	if strings.Contains(e.Endpoint+e.Detail(), "s3cr3t-value") {
		t.Fatalf("fragment token leaked: %+v", e)
	}
}

func TestHardeningShortPathTokenLeak(t *testing.T) {
	for _, seg := range []string{"abc12", "Ab1x9", "alice.smith"} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/reset/"+seg, 200, "{}"),
		}))
		if strings.Contains(e.Endpoint, seg) {
			t.Fatalf("short path value %q leaked in endpoint %q", seg, e.Endpoint)
		}
	}
}

func TestHardeningParamNameWhitespace(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/reset?%20token%20=s3cr3t-value-123", 200, "{}"),
	}))
	if e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("whitespace param name missed: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, `{" reset_token ":"s3cr3t-value-123"}`),
	}))
	if e.Verdict != VerdictResetTokenInResponse {
		t.Fatalf("whitespace field name missed: %+v", e)
	}
}

func TestHardeningBoundariesDeterminismImmutability(t *testing.T) {
	for _, status := range []int{199, 300, 304, 500} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/forgot", status, `{"token":"s3cr3t-value-123"}`),
		}))
		if e.Verdict == VerdictResetTokenInResponse || len(e.ServedTo) != 0 {
			t.Fatalf("status %d counted as served: %+v", status, e)
		}
	}
	for _, status := range []int{200, 299} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/forgot", status, "{}"),
		}))
		if e.Verdict != VerdictServed {
			t.Fatalf("status %d: verdict = %s", status, e.Verdict)
		}
	}
	input := []models.Exchange{
		ex("bob", "POST", "http://lab/forgot", 404, "{}"),
		ex("alice", "POST", "http://lab/forgot", 200, "{}"),
		ex("alice", "GET", "http://lab/reset?token=s3cr3t-value-123", 200, "{}"),
	}
	original := append([]models.Exchange{}, input...)
	first := Analyze(input)
	for i := 0; i < 20; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("nondeterministic: %+v vs %+v", got, first)
		}
	}
	if !reflect.DeepEqual(input, original) {
		t.Fatalf("input mutated")
	}
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mutated"
		if again := Analyze(input); again[0].Identities[0] == "mutated" {
			t.Fatalf("returned slices alias internal state")
		}
	}
}
