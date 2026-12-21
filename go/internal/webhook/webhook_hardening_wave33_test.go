package webhook

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave33 second pass: transition/translation spellings
// of a metadata address judge by the embedded IPv4.
func TestWave33EmbeddedMetadataDestinations(t *testing.T) {
	for _, dest := range []string{
		"http://[64:ff9b::a9fe:a9fe]/latest",                // NAT64 well-known
		"http://[64:ff9b:1:a9fe:a9:fe00::]/latest",          // NAT64 local-use /48
		"http://[2002:a9fe:a9fe::]/latest",                  // 6to4
		"http://[2001:0:4136:e378:8000:63bf:5601:5601]/",    // Teredo, XORed
		"http://[::ffff:0:a9fe:a9fe]/latest",                // SIIT
		"http://[::a9fe:a9fe]/latest",                       // IPv4-compatible
		"http://168.63.129.16/",                             // Azure wire server
		"http://169.254.169.254%09/latest",                  // encoded tab glued to host
		"\uff48\uff54\uff54\uff50://169.254.169.254/latest", // fullwidth scheme
	} {
		entries := Analyze([]models.Exchange{ex("alice", "POST",
			"https://api.example.test/settings", 200,
			`{"callback_url":"`+dest+`"}`, `{}`)})
		wave6oVerdict(t, entries, VerdictMetadataCallback)
	}
	// Documentation ranges are internal, never external;
	// a genuinely external callback stays external.
	for _, dest := range []string{"http://192.0.2.1/", "http://[2001:db8::1]/"} {
		entries := Analyze([]models.Exchange{ex("alice", "POST",
			"https://api.example.test/settings", 200,
			`{"callback_url":"`+dest+`"}`, `{}`)})
		wave6oVerdict(t, entries, VerdictInternalCallback)
	}
	entries := Analyze([]models.Exchange{ex("alice", "POST",
		"https://api.example.test/settings", 200,
		`{"callback_url":"https://hooks.example.com/cb"}`, `{}`)})
	wave6oVerdict(t, entries, VerdictCallbackServed)
}

// Wave33: carriers the first pass missed — semicolon
// query, matrix parameter, NDJSON, XML entity value,
// unquoted multipart name, response_url vocabulary.
func TestWave33Carriers(t *testing.T) {
	cases := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/webhooks?a=1;callback_url=http://169.254.169.254/", 200, `{"event":"x"}`, `{}`),
		ex("alice", "POST", "https://api.example.test/webhooks;callback_url=http://169.254.169.254/", 200, `{"event":"x"}`, `{}`),
		ex("alice", "POST", "https://api.example.test/webhooks", 200,
			"{\"event\":\"x\"}\n{\"callback_url\":\"http://169.254.169.254/\"}", `{}`),
		ex("alice", "POST", "https://api.example.test/webhooks", 200,
			`<x><callback_url>http://169.254.169.&#50;54/</callback_url></x>`, `{}`),
		ex("alice", "POST", "https://api.example.test/webhooks", 200,
			"------B\r\nContent-Disposition: form-data; name=callback_url\r\n\r\nhttp://169.254.169.254/\r\n------B--", `{}`),
		ex("alice", "POST", "https://api.example.test/settings", 200,
			`{"response_url":"http://169.254.169.254/"}`, `{}`),
	}
	for _, c := range cases {
		entries := Analyze([]models.Exchange{c})
		e := wave6oVerdict(t, entries, VerdictMetadataCallback)
		if strings.Contains(e.Endpoint+e.Detail(), "169.254") {
			t.Fatalf("destination leaked: %+v %q", e, e.Detail())
		}
	}
}

// Wave33: token/auth/api-key signature vocabulary quiets
// the verdict; fields about a signature never do, however
// long their value.
func TestWave33SignatureVocabularyAndHardMeta(t *testing.T) {
	for _, body := range []string{
		`{"bearer_token":"canarywh33value"}`, `{"auth":"canarywh33value"}`,
		`{"api_key":"canarywh33value"}`, `{"verify_token":"canarywh33value"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/hooks/receive", 200, body, `{}`),
		})
		e := wave6oVerdict(t, entries, VerdictSignatureFieldServed)
		if strings.Contains(e.Detail(), "canarywh33") {
			t.Fatalf("%s leaked: %q", body, e.Detail())
		}
	}
	for _, body := range []string{
		`{"signature_type":"hmac-sha256-longvalue"}`,
		`{"token_id":"canarywh33longidentifier"}`,
		`{"signature_status":"verified-longvalue"}`,
		`{"secret_question":"canarywh33longanswer"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/hooks/receive", 200, body, `{}`),
		})
		wave6oVerdict(t, entries, VerdictUnsignedLookingServe)
	}
}

// Wave33: case spellings group (cross-identity is not
// split by /Webhooks vs /webhooks), an identity cannot
// forge a line, Detail does not mutate the caller's
// slice, and a static asset under a hook mount is not
// endpoint surface on a read.
func TestWave33GroupingIdentityAndAsset(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/Webhooks", 200, `{"event":"x"}`, `{}`),
		ex("bob", "POST", "https://api.example.test/webhooks", 200, `{"event":"x"}`, `{}`),
	})
	wave6oVerdict(t, entries, VerdictCrossIdentityServed)

	entries = Analyze([]models.Exchange{
		ex("alice\nFAKE", "POST", "https://api.example.test/webhooks", 200, `{"event":"x"}`, `{}`),
	})
	for _, e := range entries {
		for _, id := range e.Identities {
			if strings.ContainsAny(id, "\n\r") {
				t.Fatalf("identity forged a line: %q", id)
			}
		}
	}
	ids := []string{"alice\u202e"}
	e := Entry{Method: "POST", Endpoint: "https://h.example.test/webhooks",
		Verdict: VerdictEndpointServed, Identities: ids, Hits: 1, Statuses: []int{200}}
	_ = e.Detail()
	if ids[0] != "alice\u202e" {
		t.Fatalf("Detail mutated caller slice: %q", ids)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/hooks/app.js", 200, ``, `{}`),
	}); len(entries) != 0 {
		t.Fatalf("asset inventoried as endpoint: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/hooks/list", 200, ``, `{}`),
	}); len(entries) != 1 {
		t.Fatalf("hook endpoint not inventoried: %+v", entries)
	}
}

// Wave33: IPv6 endpoint spellings group, zone text and
// dotted-quad path segments are never printed, and the
// result is deterministic under reversed input.
func TestWave33EndpointCanonicalisationAndDeterminism(t *testing.T) {
	in := []models.Exchange{
		ex("alice", "POST", "https://[0:0:0:0:0:0:0:1]/webhooks", 200, `{"event":"x"}`, `{}`),
		ex("bob", "POST", "https://[::1]/webhooks", 200, `{"event":"x"}`, `{}`),
		ex("carol", "POST", "https://api.example.test/webhooks;callback_url=http://169.254.169.254/", 200, `{"event":"x"}`, `{}`),
	}
	entries := Analyze(in)
	wave6oVerdict(t, entries, VerdictCrossIdentityServed)
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "169.254") || strings.Contains(e.Endpoint, "254.169") {
			t.Fatalf("address segment printed: %+v", e)
		}
	}
	rev := []models.Exchange{in[2], in[1], in[0]}
	if a, b := Analyze(in), Analyze(rev); !reflect.DeepEqual(a, b) {
		t.Fatalf("nondeterministic:\n%+v\n%+v", a, b)
	}
	e := onlyEntry(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://[fe80::1%25sk-live-canarywh33zone]/webhooks", 200, `{"event":"x"}`, `{}`),
	}))
	if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), "canarywh33zone") {
		t.Fatalf("IPv6 zone leaked: %+v", e)
	}
}

func onlyEntry(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	return entries[0]
}
