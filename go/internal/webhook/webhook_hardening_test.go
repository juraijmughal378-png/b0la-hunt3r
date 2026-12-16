package webhook

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 14 (2026-12-16): adversarial FP/TP/boundary.

func TestHardeningDestinationSpellingVariants(t *testing.T) {
	cases := map[string]hostCategory{
		"169.254.169.254/latest/meta-data/":  categoryMetadata,
		"http://[fd00:ec2::254]/latest/":     categoryMetadata,
		"http://169.254.170.2/v2/":           categoryMetadata,
		"localhost:8080/hook":                categoryInternal,
		"http://foo.localhost/hook":          categoryInternal,
		"http://2130706433/hook":             categoryInternal,
		"http://0x7f000001/hook":             categoryInternal,
		"http://0177.0.0.1/hook":             categoryInternal,
		"http://127.1/hook":                  categoryInternal,
		"http://[::ffff:127.0.0.1]/hook":     categoryInternal,
		"https:\\\\10.0.0.9\\hook":           categoryInternal,
		"http://metadata.google.internal../": categoryMetadata,
		"https://hooks.example.test/hook":    categoryExternal,
		"http://8.8.8.8/hook":                categoryExternal,
		"http://example.test@10.0.0.9/hook":  categoryInternal,
		"http://10.0.0.9@example.test/hook":  categoryExternal,
	}
	for value, want := range cases {
		got, ok := classifyDestination(value)
		if !ok || got != want {
			t.Errorf("classifyDestination(%q) = (%v,%v), want %v", value, got, ok, want)
		}
	}
}

func TestHardeningSignatureNameAndEmptyValueShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/a", 200, `{"x-hub-signature-256":"sha256=abc"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/b", 200, `{"stripe-signature":"t=1,v1=abc"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/c", 200, `{"signature":""}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/d", 200, `{"signature":null}`, `{}`),
	})
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Verdict]++
	}
	if counts[VerdictSignatureFieldServed] != 2 || counts[VerdictUnsignedLookingServe] != 2 {
		t.Fatalf("signed/unsigned counts = %v entries %+v", counts, entries)
	}
}

func TestHardeningCallbackFieldShapesAndUnclassifiable(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/subscribe", 201, `{"callback_uri":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe", 201, `{"data":{"webhook_endpoint":"http://10.0.0.9/hook"}}`, `{}`),
		// A callback field with an unclassifiable value is a
		// registration attempt, not an unsigned receiver payload.
		ex("alice", "POST", "http://h.test/webhooks/register", 201, `{"callback_url":"not a url"}`, `{}`),
	})
	v := verdicts(entries)
	internal := 0
	for _, e := range entries {
		if e.Verdict == VerdictInternalCallback {
			internal++
		}
	}
	if internal != 2 {
		t.Fatalf("internal callback shapes = %+v", entries)
	}
	if v[VerdictUnsignedLookingServe] != nil {
		t.Fatalf("unclassifiable callback dressed as receiver: %+v", entries)
	}
}

func TestHardeningPathAndEndpointGrouping(t *testing.T) {
	for _, u := range []string{
		"http://h.test/hook-receiver", "http://h.test/hooks.json",
		"http://h.test/%77ebhooks/stripe", "http://h.test/my-hooks/x",
	} {
		if !isWebhookPath(u) {
			t.Errorf("isWebhookPath(%q) = false", u)
		}
	}
	if isWebhookPath("http://h.test/hookworms") || isWebhookPath("http://h.test/shook") {
		t.Fatal("hook substring inside a word flagged")
	}
	a := endpointTemplate("https://H.Test.:443/webhooks/123;jsessionid=abc123")
	b := endpointTemplate("https://h.test/webhooks/456")
	if a != b || strings.Contains(a, "abc123") {
		t.Fatalf("templates %q vs %q", a, b)
	}
}

func TestHardeningCrossIdentityAndDeleteAndDetailControls(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "DELETE", "http://h.test/api/webhooks/1", 200, `{}`, `{}`),
		ex(" Alice ", "DELETE", "http://h.test/api/webhooks/2", 200, `{}`, `{}`),
		ex("", "DELETE", "http://h.test/api/webhooks/3", 200, `{}`, `{}`),
	})
	if verdicts(entries)[VerdictCrossIdentityServed] != nil {
		t.Fatalf("same/empty identity manufactured cross-identity: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice\nforged", "DELETE", "http://h.test/api/webhooks/1", 200, `{}`, `{}`),
		ex("bob", "DELETE", "http://h.test/api/webhooks/2", 200, `{}`, `{}`),
	})
	c := verdicts(entries)[VerdictCrossIdentityServed]
	if c == nil {
		t.Fatalf("DELETE cross-identity missed: %+v", entries)
	}
	if strings.Contains(c.Detail(), "\nforged") {
		t.Fatalf("detail forged a line: %q", c.Detail())
	}
	huge := `{"data":"` + strings.Repeat("x", 1<<20) + `"}`
	_ = Analyze([]models.Exchange{ex("alice", "POST", "http://h.test/webhooks/x", 200, huge, `{}`)})
}
