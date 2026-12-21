package signedurl

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32 reviewer second pass: capability shapes the
// first pass missed, each confirmed pre-fix.
func TestWave32CapabilityShapes(t *testing.T) {
	one := func(url string) Entry {
		t.Helper()
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, ""),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: %+v", url, entries)
		}
		return entries[0]
	}
	// JWT as token=: lifetime proven from iat/exp claims,
	// claim values never printed.
	jwt := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"iat":1700000000,"exp":1702592000}`)) +
		".signaturepart"
	e := one("https://a.example.test/dl?token=" + jwt)
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 ||
		strings.Contains(e.Detail(), jwt) {
		t.Fatalf("jwt token: %+v", e)
	}
	// JWT with exp only: unjudgeable, not no-expiry.
	jwtExp := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1893456000}`)) + ".sig"
	e = one("https://a.example.test/dl?jwt=" + jwtExp)
	if e.Verdict != VerdictUnjudgeable || e.Param != "exp" {
		t.Fatalf("jwt exp only: %+v", e)
	}
	// Fragment-carried parameters.
	e = one("https://a.example.test/dl#sig=abc&expires_in=2592000")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("fragment: %+v", e)
	}
	// CloudFront custom policy window proves lifetime.
	policy := base64.StdEncoding.EncodeToString([]byte(
		`{"Statement":[{"Resource":"https://d.example.test/*","Condition":{"DateGreaterThan":{"AWS:EpochTime":1700000000},"DateLessThan":{"AWS:EpochTime":1702592000}}}]}`))
	e = one("https://d.example.test/o?Policy=" + policy + "&Signature=x&Key-Pair-Id=K1")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 ||
		e.Param != "Policy" {
		t.Fatalf("cloudfront policy window: %+v", e)
	}
	// ttl duration, float and unit duration spellings.
	e = one("https://a.example.test/dl?sig=abc&ttl=2592000")
	if e.Verdict != VerdictLongLived || e.Param != "ttl" {
		t.Fatalf("ttl: %+v", e)
	}
	// Epoch-scale ttl is an instant: unjudgeable.
	e = one("https://a.example.test/dl?sig=abc&ttl=1893456000")
	if e.Verdict != VerdictUnjudgeable {
		t.Fatalf("epoch ttl: %+v", e)
	}
	e = one("https://a.example.test/dl?sig=abc&expires_in=2592000.0")
	if e.Verdict != VerdictLongLived {
		t.Fatalf("float duration: %+v", e)
	}
	e = one("https://a.example.test/dl?sig=abc&expires_in=30d")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("unit duration: %+v", e)
	}
	// expires_at epoch beside a signature: unjudgeable.
	e = one("https://a.example.test/dl?sig=abc&expires_at=1893456000")
	if e.Verdict != VerdictUnjudgeable || e.Param != "expires_at" {
		t.Fatalf("expires_at: %+v", e)
	}
	// imgix s= beside an epoch expiry.
	e = one("https://a.example.test/img.png?s=abc123&expires=1893456000")
	if e.Verdict != VerdictUnjudgeable {
		t.Fatalf("imgix s: %+v", e)
	}
	// A cloud signature beside a stray SigAlg is not SAML.
	e = one("https://a.example.test/dl?X-Amz-Signature=abc&SigAlg=x&X-Amz-Expires=2592000")
	if e.Verdict != VerdictLongLived {
		t.Fatalf("amz beside sigalg: %+v", e)
	}
	// ISO X-Amz-Date pairs with epoch Expires.
	e = one("https://a.example.test/dl?X-Amz-Signature=abc&X-Amz-Date=2023-11-14T22:13:20Z&Expires=1702592000")
	if e.Verdict != VerdictLongLived || e.MaxLifetimeSeconds != 2592000 {
		t.Fatalf("iso amz date: %+v", e)
	}
	// inet_aton loopback spellings group with localhost.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://0177.0.0.1/dl?sig=abc&expires_in=60", 200, ""),
		ex("alice", "GET", "https://2130706433/dl?sig=def&expires_in=60", 200, ""),
		ex("alice", "GET", "https://localhost/dl?sig=ghi&expires_in=60", 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Endpoint != "https://localhost" {
		t.Fatalf("loose loopback: %+v", entries)
	}
}
