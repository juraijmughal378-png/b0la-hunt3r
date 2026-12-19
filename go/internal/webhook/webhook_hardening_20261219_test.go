package webhook

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: lookalike spellings must judge
// like their plain forms, form/XML carriers must not be
// dropped whole, and no secret/email/bidi material may
// reach an entry or its Detail.

func blobOf(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%+v %s\n", e, e.Detail())
	}
	return b.String()
}

func TestH19IdentityAndMethodLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("ghp_canarysecretvalue123456", "POST", "http://h.test/webhooks/a", 200, `{"type":"ping"}`, `{}`),
		ex("alice@canary.example.test", "POST", "http://h.test/webhooks/b", 200, `{"type":"ping"}`, `{}`),
		ex("alice", "Bearer canarysecretvalue", "http://h.test/webhooks/c", 200, `{"type":"ping"}`, `{}`),
		ex("alice", strings.Repeat("X", 200), "http://h.test/webhooks/d", 200, `{"type":"ping"}`, `{}`),
	})
	blob := blobOf(entries)
	for _, leak := range []string{"canarysecretvalue", "alice@canary", strings.Repeat("X", 100)} {
		if strings.Contains(blob, leak) {
			t.Fatalf("identity/method leaked %q:\n%s", leak, blob)
		}
	}
	// Fullwidth method is a write; lookalike identity
	// spellings are one identity, not a cross-identity
	// fabrication.
	entries = Analyze([]models.Exchange{
		ex("alice", "ＰＯＳＴ", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
		ex("ａｌｉｃｅ", "POST", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
		ex("alice\u202e", "POST", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
		ex("аlice", "POST", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
	})
	if verdicts(entries)[VerdictCrossIdentityServed] != nil {
		t.Fatalf("lookalike identity manufactured cross-identity: %+v", entries)
	}
	u := verdicts(entries)[VerdictUnsignedLookingServe]
	if u == nil || u.Hits != 4 || len(u.Identities) != 1 || u.Identities[0] != "alice" {
		t.Fatalf("lookalike spellings did not aggregate: %+v", entries)
	}
	if strings.Contains(blobOf(entries), "\u202e") {
		t.Fatalf("bidi rode into entry: %s", blobOf(entries))
	}
	// Two distinct secret-shaped labels stay distinct
	// records (redaction must not merge them away).
	entries = Analyze([]models.Exchange{
		ex("ghp_canarysecretvalue111111", "POST", "http://h.test/webhooks/y", 200, `{"type":"ping"}`, `{}`),
		ex("ghp_canarysecretvalue222222", "POST", "http://h.test/webhooks/y", 200, `{"type":"ping"}`, `{}`),
	})
	u = verdicts(entries)[VerdictUnsignedLookingServe]
	if u == nil || len(u.Identities) != 2 {
		t.Fatalf("distinct secret labels merged: %+v", entries)
	}
}

func TestH19FormAndXMLCallbackCarriers(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Semicolon separator and a malformed pair must not
		// discard the whole form body.
		ex("alice", "POST", "http://h.test/api/subscribe", 201,
			"callback_url=http%3A%2F%2F10.0.0.9%2Fhook;other=1", `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe2", 201,
			"note=100%&callback_url=http%3A%2F%2F10.0.0.9%2Fhook", `{}`),
		// XML receiver/registration shape.
		ex("alice", "POST", "http://h.test/api/subscribe3", 201,
			`<event><callback_url>http://10.0.0.9/hook</callback_url></event>`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/xml", 200,
			`<event><signature>canaryvalue</signature></event>`, `{}`),
	})
	internal := 0
	for _, e := range entries {
		if e.Verdict == VerdictInternalCallback {
			internal++
		}
	}
	if internal != 3 {
		t.Fatalf("form/XML callback carriers missed: %+v", entries)
	}
	if verdicts(entries)[VerdictSignatureFieldServed] == nil {
		t.Fatalf("XML signature field missed: %+v", entries)
	}
	if strings.Contains(blobOf(entries), "canaryvalue") {
		t.Fatalf("XML signature value leaked: %s", blobOf(entries))
	}
}

func TestH19FieldNameLookalikesAndNesting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/a", 201, `{"ｃallback_url":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/b", 201, `{"callbаck_url":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/c", 201, "{\"callback\\u200b_url\":\"http://10.0.0.9/hook\"}", `{}`),
		ex("alice", "POST", "http://h.test/api/d", 201, `{"data[config[callback_url]]":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/e", 201, `{"webhook_endpoint_url":"http://10.0.0.9/hook"}`, `{}`),
		// Lookalikes stay quiet.
		ex("alice", "POST", "http://h.test/api/f", 201, `{"callback_url_hint":"http://10.0.0.9/hook"}`, `{}`),
	})
	internal := 0
	for _, e := range entries {
		if e.Verdict == VerdictInternalCallback {
			internal++
		}
		if e.Endpoint == "http://h.test/api/f" {
			t.Fatalf("lookalike field flagged: %+v", e)
		}
	}
	if internal != 5 {
		t.Fatalf("field-name spellings missed (%d internal): %+v", internal, entries)
	}
}

func TestH19SignatureVocabulary(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/a", 200, `{"shared_secret":"x"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/b", 200, `{"signing_key":"x"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/c", 200, `{"client_secret":"x"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/d", 200, `{"access_token":"x"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/e", 200, `{"valid_signature":"sha256=canaryvalue0123456789"}`, `{}`),
		// Meta fields about a secret carry none.
		ex("alice", "POST", "http://h.test/webhooks/f", 200, `{"secret_question":"pet?"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/g", 200, `{"signature_verified":true}`, `{}`),
	})
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Verdict]++
	}
	if counts[VerdictSignatureFieldServed] != 5 || counts[VerdictUnsignedLookingServe] != 2 {
		t.Fatalf("signature vocabulary counts = %v entries %+v", counts, entries)
	}
	if strings.Contains(blobOf(entries), "canaryvalue") {
		t.Fatalf("signature value leaked: %s", blobOf(entries))
	}
}

func TestH19DestinationSchemeAndReservedShapes(t *testing.T) {
	cases := map[string]hostCategory{
		"http:example.test/hook":        categoryExternal,
		"http:169.254.169.254/latest":   categoryMetadata,
		"https:/169.254.169.254/":       categoryMetadata,
		"https:///10.0.0.9/hook":        categoryInternal,
		"\x01\x02http://10.0.0.9/hook":  categoryInternal,
		"http://198.18.0.1/hook":        categoryInternal,
		"http://240.0.0.1/hook":         categoryInternal,
		"http://239.1.2.3/hook":         categoryInternal,
		"http://[ff05::1]/hook":         categoryInternal,
		"http://app.localtest.me/hook":  categoryInternal,
		"http://127.0.0.1.xip.io/hook":  categoryInternal,
		"http://169.254.169.254.xip.io": categoryMetadata,
		"http://8.8.8.8.xip.io/hook":    categoryExternal,
	}
	for value, want := range cases {
		got, ok := classifyDestination(value)
		if !ok || got != want {
			t.Errorf("classifyDestination(%q) = (%v,%v), want %v", value, got, ok, want)
		}
	}
}

func TestH19PathLookalikesAndCamel(t *testing.T) {
	for _, u := range []string{
		"http://h.test/hookReceiver", "http://h.test/hooksReceiver",
		"http://h.test/ｗebhooks/x", "http://h.test/web\u200bhooks/x",
		"http://h.test/callbаck/x", `http://h.test\webhooks\x`,
	} {
		if !isWebhookPath(u) {
			t.Errorf("isWebhookPath(%q) = false", u)
		}
	}
	if isWebhookPath("http://h.test/hookworms") || isWebhookPath("http://h.test/shook") {
		t.Fatal("hook substring inside a word flagged")
	}
}

func TestH19EndpointTemplateLeakageAndGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://sk-live-canarysecretvalue.h.test/webhooks/a", 200, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "https://h.test:0443/webhooks/b", 200, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "https://h.test/webhooks/b", 200, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/42:cancel", 200, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/43:cancel", 200, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/"+strings.Repeat("a", 500), 200, `{"type":"ping"}`, `{}`),
	})
	blob := blobOf(entries)
	if strings.Contains(blob, "canarysecretvalue") || strings.Contains(blob, "42:cancel") ||
		strings.Contains(blob, strings.Repeat("a", 200)) {
		t.Fatalf("endpoint leaked:\n%s", blob)
	}
	byEndpoint := map[string]int{}
	for _, e := range entries {
		byEndpoint[e.Endpoint] = e.Hits
	}
	if byEndpoint["https://h.test/webhooks/b"] != 2 {
		t.Fatalf("leading-zero default port split grouping: %+v", entries)
	}
	if byEndpoint["http://h.test/webhooks/{id}:cancel"] != 2 {
		t.Fatalf("colon custom-method ID not folded/grouped: %+v", entries)
	}
	// Hand-built Detail must not print bidi or a
	// secret-shaped param/identity.
	d := Entry{Method: "POST", Endpoint: "http://h.test/webhooks/x",
		Verdict: VerdictUnsignedLookingServe, Param: "ghp_canarysecretvalue123456",
		Identities: []string{"alice\u202e"}, Hits: 1, Statuses: []int{200}}
	if strings.Contains(d.Detail(), "canarysecretvalue") || strings.Contains(d.Detail(), "\u202e") {
		t.Fatalf("hand-built Detail leaked: %q", d.Detail())
	}
}
