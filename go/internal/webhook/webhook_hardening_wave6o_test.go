package webhook

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave6oVerdict(t *testing.T, entries []Entry, verdict string) *Entry {
	t.Helper()
	for i := range entries {
		if entries[i].Verdict == verdict {
			return &entries[i]
		}
	}
	t.Fatalf("no %s entry in %+v", verdict, entries)
	return nil
}

// Wave6-O: a percent-encoded host, tab-split or
// backslash URL no longer drops the exchange entirely.
func TestWave6OPercentHostAndBrowserCleanup(t *testing.T) {
	for _, raw := range []string{
		"https://%61pi.example.test/webhooks?callback_url=http://169.254.169.254/latest",
		"https://api.example.test/web\thooks?callback_url=http://169.254.169.254/latest",
		`https:\\api.example.test\webhooks?callback_url=http://169.254.169.254/latest`,
		"\x01https://api.example.test/webhooks?callback_url=http://169.254.169.254/latest",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "POST", raw, 200, `{"event":"x"}`, `{}`)})
		e := wave6oVerdict(t, entries, VerdictMetadataCallback)
		if e.Endpoint != "https://api.example.test/webhooks" {
			t.Fatalf("%q endpoint %q", raw, e.Endpoint)
		}
		if strings.Contains(e.Detail(), "169.254") {
			t.Fatalf("%q leaked destination: %q", raw, e.Detail())
		}
	}
}

// Wave6-O: XML CDATA, namespace and attribute carriers,
// plus multipart form fields (file parts skipped).
func TestWave6OXMLAndMultipartCarriers(t *testing.T) {
	bodies := []string{
		`<x><callback_url><![CDATA[http://169.254.169.254/latest]]></callback_url></x>`,
		`<x:callback_url>http://169.254.169.254/latest</x:callback_url>`,
		`<webhook callback_url="http://169.254.169.254/latest"/>`,
		`<webhook callback_url='http://169.254.169.254/latest'/>`,
		"------B\r\nContent-Disposition: form-data; name=\"callback_url\"\r\n\r\nhttp://169.254.169.254/latest\r\n------B--",
		"------B\nContent-Disposition: form-data; name=\"callback_url\"\n\nhttp://169.254.169.254/latest\n------B--",
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/webhooks", 200, body, `{}`),
		})
		wave6oVerdict(t, entries, VerdictMetadataCallback)
	}
	// A file part named callback_url is an upload, not a
	// registration field.
	entries := Analyze([]models.Exchange{ex("alice", "POST",
		"https://api.example.test/webhooks", 200,
		"------B\r\nContent-Disposition: form-data; name=\"callback_url\"; filename=\"x.txt\"\r\n\r\nhttp://169.254.169.254/latest\r\n------B--", `{}`)})
	for _, e := range entries {
		if e.Verdict == VerdictMetadataCallback {
			t.Fatalf("file part judged as callback: %+v", entries)
		}
	}
	// XML signature attribute quiets the unsigned-looking
	// verdict the same way an element does.
	entries = Analyze([]models.Exchange{ex("alice", "POST",
		"https://api.example.test/hooks/receive", 200,
		`<event signature="canarywh6o1signaturevalue"/>`, `{}`)})
	wave6oVerdict(t, entries, VerdictSignatureFieldServed)
}

// Wave6-O: signature vocabulary (sig/digest/mac/
// authorization) and callback vocabulary (listener and
// subscription URLs, nested callback object).
func TestWave6OVocabularyAndNestedCallback(t *testing.T) {
	for _, body := range []string{
		`{"sig":"canarywh6o2value"}`, `{"digest":"canarywh6o2value"}`,
		`{"mac":"canarywh6o2value"}`, `{"authorization":"Bearer canarywh6o2"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/hooks/receive", 200, body, `{}`),
		})
		e := wave6oVerdict(t, entries, VerdictSignatureFieldServed)
		if strings.Contains(e.Detail(), "canarywh6o2") {
			t.Fatalf("%s leaked: %q", body, e.Detail())
		}
	}
	// Meta fields about a digest still do not quiet it.
	entries := Analyze([]models.Exchange{ex("alice", "POST",
		"https://api.example.test/hooks/receive", 200,
		`{"digest_algorithm":"sha256","mac_address":"aa:bb:cc:dd:ee:ff"}`, `{}`)})
	wave6oVerdict(t, entries, VerdictUnsignedLookingServe)

	for _, body := range []string{
		`{"listener_url":"http://169.254.169.254/latest"}`,
		`{"subscription_url":"http://169.254.169.254/latest"}`,
		`{"callback":{"url":"http://169.254.169.254/latest"}}`,
		`{"webhook":{"endpoint":"http://169.254.169.254/latest"}}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/settings", 200, body, `{}`),
		})
		wave6oVerdict(t, entries, VerdictMetadataCallback)
	}
}

// Wave6-O: dot segments group with the resolved path, an
// unbounded scheme is not printed, and a hand-built entry
// cannot forge a detail line or print a secret.
func TestWave6ODotSegmentsSchemeAndDetailScrub(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/a/../webhooks", 200, `{"event":"x"}`, `{}`),
		ex("bob", "POST", "https://api.example.test/%2e/webhooks", 200, `{"event":"x"}`, `{}`),
	})
	wave6oVerdict(t, entries, VerdictCrossIdentityServed)
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "..") {
			t.Fatalf("dot segment kept: %+v", e)
		}
	}
	long := strings.Repeat("a", 40)
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", long+"://api.example.test/webhooks", 200, `{"event":"x"}`, `{}`),
	})
	if len(entries) == 0 || strings.Contains(entries[0].Endpoint, long) {
		t.Fatalf("unbounded scheme printed: %+v", entries)
	}
	e := Entry{
		Method: "POST", Endpoint: "https://h.example.test/webhooks\nFAKE sk-live-canarywh6o3",
		Verdict: VerdictUnsignedLookingServe, Kind: KindReceiverPayload,
		Identities: []string{"victim6o@example.test\nFAKE2"}, Hits: 1, Statuses: []int{200},
	}
	d := e.Detail()
	if strings.Contains(d, "\n") || strings.Contains(d, "canarywh6o3") ||
		strings.Contains(d, "victim6o@example.test") {
		t.Fatalf("detail not scrubbed: %q", d)
	}
}

// Wave6-O: determinism under reversed input with the new
// carriers in play, and inputs are not mutated.
func TestWave6ODeterminism(t *testing.T) {
	in := []models.Exchange{
		ex("alice", "POST", "https://%61pi.example.test/webhooks", 200,
			`<x><callback_url><![CDATA[http://169.254.169.254/]]></callback_url></x>`, `{}`),
		ex("bob", "POST", "https://api.example.test/hooks/receive", 200,
			`{"digest":"canarywh6o4value"}`, `{}`),
		ex("carol", "POST", "https://api.example.test/a/../webhooks", 403,
			`{"event":"x"}`, `{}`),
	}
	rev := []models.Exchange{in[2], in[1], in[0]}
	a, b := Analyze(in), Analyze(rev)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterministic:\n%+v\n%+v", a, b)
	}
	for _, e := range a {
		if strings.Contains(e.Detail(), "canarywh6o4") || strings.Contains(e.Detail(), "169.254") {
			t.Fatalf("leak: %q", e.Detail())
		}
	}
}
