package webhook

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: req, ResponseBody: resp}
}

func verdicts(entries []Entry) map[string]*Entry {
	out := map[string]*Entry{}
	for i := range entries {
		out[entries[i].Verdict] = &entries[i]
	}
	return out
}

func TestInternalAndMetadataCallback(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"http://169.254.169.254/latest/meta-data/"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/hooks", 201,
			`{"webhook_url":"http://10.0.0.5:8080/hook?token=secret-value"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/notify", 201,
			`{"notify_url":"https://hooks.example.test/x"}`, `{}`),
	})
	v := verdicts(entries)
	if v[VerdictMetadataCallback] == nil || v[VerdictInternalCallback] == nil ||
		v[VerdictCallbackServed] == nil {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		d := e.Detail()
		if strings.Contains(d, "169.254") || strings.Contains(d, "10.0.0.5") ||
			strings.Contains(d, "secret-value") || strings.Contains(d, "hooks.example") {
			t.Fatalf("destination leaked: %s", d)
		}
	}
}

func TestUnsignedLookingIsHonestAboutHeaders(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/stripe", 200,
			`{"type":"payment.succeeded","data":{"id":"evt_1"}}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/signed", 200,
			`{"type":"ping","signature":"secret-value"}`, `{}`),
	})
	v := verdicts(entries)
	u := v[VerdictUnsignedLookingServe]
	if u == nil || !strings.Contains(u.Detail(), "signature headers are not recorded") {
		t.Fatalf("entries=%+v", entries)
	}
	if v[VerdictSignatureFieldServed] == nil {
		t.Fatalf("signed-field entry missing: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "secret-value") {
			t.Fatalf("value leaked: %s", e.Detail())
		}
	}
}

func TestCrossIdentityRegistration(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"https://a.example.test/hook"}`, `{}`),
		ex("bob", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"https://b.example.test/hook"}`, `{}`),
		// Single identity elsewhere: no cross-identity entry.
		ex("alice", "POST", "http://h.test/api/callbacks", 201,
			`{"callback_url":"https://a.example.test/hook"}`, `{}`),
	})
	v := verdicts(entries)
	c := v[VerdictCrossIdentityServed]
	if c == nil || len(c.Identities) != 2 || c.Hits != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	if !strings.Contains(c.Detail(), "privilege is not recorded") {
		t.Fatalf("detail overclaims: %s", c.Detail())
	}
}

func TestRefusedAndQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/x", 403, `{"type":"ping"}`, `{}`),
		ex("alice", "GET", "http://h.test/api/items", 200, "", `[]`),
		ex("alice", "POST", "http://h.test/api/items", 201, `{"name":"x"}`, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictRefused {
		t.Fatalf("entries=%+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil flagged: %+v", entries)
	}
}

func TestEndpointSurface(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://h.test/api/webhooks", 200, "", `[]`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictEndpointServed {
		t.Fatalf("entries=%+v", entries)
	}
}
