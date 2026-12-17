package webhook

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 48: encoded/obfuscated spellings must be
// judged like their plain forms, lookalikes must stay
// quiet, and no secret/PII value (or attacker-chosen name
// fragment carrying one) may reach an entry or its Detail.

func TestWave48EncodedAndAltHostSpellings(t *testing.T) {
	cases := map[string]hostCategory{
		"http://%31%32%37.0.0.1/hook":                categoryInternal,
		"http://127%2e0%2e0%2e1/hook":                categoryInternal,
		"http://%6cocalhost/hook":                    categoryInternal,
		"http://%31%36%39.254.169.254/":              categoryMetadata,
		"http://127。0。0。1/hook":                      categoryInternal,
		"http://metadata。google。internal/":           categoryMetadata,
		"http://１２７.0.0.1/hook":                      categoryInternal,
		"http://[fd00:0ec2:0:0:0:0:0:254]/":          categoryMetadata,
		"http://[0:0:0:0:0:0:0:1]/hook":              categoryInternal,
		"http://[::ffff:a9fe:a9fe]/":                 categoryMetadata,
		"http://127.0.0.1.nip.io/hook":               categoryInternal,
		"http://169.254.169.254.nip.io/":             categoryMetadata,
		"http://10-0-0-9.sslip.io/hook":              categoryInternal,
		"http://8.8.8.8.nip.io/hook":                 categoryExternal,
		"http://localhost.evil.test/hook":            categoryExternal,
		"http://metadata.google.internal.evil.test/": categoryExternal,
		"http://example.localhost.evil.test/hook":    categoryExternal,
		"http://hooks.example.test/hook":             categoryExternal,
		"http://dead.beef/hook":                      categoryExternal,
		"http://abc/hook":                            categoryInternal,
		"http://172.15.0.1/hook":                     categoryExternal,
		"http://172.16.0.1/hook":                     categoryInternal,
		"http://172.31.0.1/hook":                     categoryInternal,
		"http://172.32.0.1/hook":                     categoryExternal,
	}
	for value, want := range cases {
		got, ok := classifyDestination(value)
		if !ok || got != want {
			t.Errorf("classifyDestination(%q) = (%v,%v), want %v", value, got, ok, want)
		}
	}
	for _, value := range []string{
		"http://256.256.256.256/hook", "http://1.2.3.4.5/hook",
		"http://4294967296/hook", "http://0x100000000/hook",
		"http://99999999999999999999/hook",
	} {
		if got, ok := classifyDestination(value); ok {
			t.Errorf("classifyDestination(%q) = (%v,true), want unclassifiable", value, got)
		}
	}
}

func TestWave48CallbackFieldEncodedSpellingsAndLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/subscribe?callback%5furl=http%3A%2F%2F10.0.0.9%2Fhook", 201, `{}`, `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe", 201, `{"callback\u005furl":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe", 201,
			"canarysecret[callback_url]=http%3A%2F%2F10.0.0.9%2Fhook", `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe", 201,
			"callback_url[]=http%3A%2F%2F10.0.0.9%2Fhook", `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe", 201,
			`{"webhook_url":["https://hooks.example.test/x","http://10.0.0.9/hook"]}`, `{}`),
		ex("alice", "POST", "http://h.test/api/other", 201, `{"mycallback_url":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/other", 201, `{"callback_url_backup":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/other", 201, `{"callback_url_hint":"http://10.0.0.9/hook"}`, `{}`),
	})
	internal := 0
	for _, e := range entries {
		if e.Verdict == VerdictInternalCallback {
			internal++
		}
		if strings.Contains(fmt.Sprintf("%+v", e)+e.Detail(), "canarysecret") {
			t.Fatalf("bracket prefix leaked: %+v %s", e, e.Detail())
		}
		if e.Endpoint == "http://h.test/api/other" {
			t.Fatalf("lookalike field flagged: %+v", e)
		}
	}
	if internal == 0 {
		t.Fatalf("encoded callback spellings missed: %+v", entries)
	}
	// The array-valued webhook_url specifically: its
	// internal element must judge the entry internal.
	found := false
	for _, e := range entries {
		if e.Param == "webhook_url" && e.Verdict == VerdictInternalCallback {
			found = true
		}
	}
	if !found {
		t.Fatalf("array callback destination missed: %+v", entries)
	}
}

func TestWave48SignatureMetaAndFalseValuesStayUnsigned(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/a", 200, `{"type":"ping","signature_verified":true}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/b", 200, `{"type":"ping","signature":false}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/c", 200, `{"type":"ping","signature":[]}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/d", 200, `{"design":"x","signal":"y","assignment":"z"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/e", 200, `{"stripe-signature":"canaryvalue"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/f", 200, `{"signature-canarysecretvalue":"x"}`, `{}`),
	})
	counts := map[string]int{}
	for _, e := range entries {
		counts[e.Verdict]++
		blob := fmt.Sprintf("%+v", e) + e.Detail()
		if strings.Contains(blob, "canaryvalue") || strings.Contains(blob, "canarysecretvalue") {
			t.Fatalf("signature name/value leaked: %s", blob)
		}
	}
	if counts[VerdictUnsignedLookingServe] != 4 || counts[VerdictSignatureFieldServed] != 2 {
		t.Fatalf("signed/unsigned counts = %v entries %+v", counts, entries)
	}
}

func TestWave48MethodIdentityPaddingAggregationNoInjection(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("Alice", " post ", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
		ex(" alice ", "POST", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
		ex("alice\u200b", "PoSt", "http://h.test/webhooks/x", 200, `{"type":"ping"}`, `{}`),
	})
	if verdicts(entries)[VerdictCrossIdentityServed] != nil {
		t.Fatalf("same identity manufactured cross-identity: %+v", entries)
	}
	u := verdicts(entries)[VerdictUnsignedLookingServe]
	if u == nil || u.Hits != 3 || len(u.Identities) != 1 {
		t.Fatalf("padding did not aggregate: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST\nforged-line", "http://h.test/api/subscribe", 201,
			`{"callback_url":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice\u2028forged", "DELETE", "http://h.test/api/webhooks/1", 200, `{}`, `{}`),
		ex("bob", "DELETE", "http://h.test/api/webhooks/2", 200, `{}`, `{}`),
	})
	for _, e := range entries {
		d := e.Detail()
		if strings.ContainsAny(d, "\n\r\u2028\u2029\u0085") || strings.Contains(e.Method, "\n") {
			t.Fatalf("detail line injection: %q method %q", d, e.Method)
		}
	}
}

func TestWave48DeterminismReversedInput(t *testing.T) {
	in := []models.Exchange{
		ex("Alice", "POST", "http://h.test/api/webhooks", 201, `{"callback_url":"https://a.example.test/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/webhooks", 200, `{"data[callback_url]":"https://a.example.test/hook"}`, `{}`),
		ex("bob", "POST", "http://h.test/api/webhooks", 201, `{"callback_url":"http://10.0.0.9/hook"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/recv?token=x&hmac=y&signature=z", 200, `{"type":"ping"}`, `{}`),
		ex("bob", "GET", "http://h.test/api/webhooks", 403, ``, `{}`),
	}
	rev := make([]models.Exchange, len(in))
	for i, e := range in {
		rev[len(in)-1-i] = e
	}
	a, b := Analyze(in), Analyze(rev)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("reversed input changed output:\n%+v\n%+v", a, b)
	}
	for i := 0; i < 20; i++ {
		if got := Analyze(in); !reflect.DeepEqual(a, got) {
			t.Fatalf("run %d differed:\n%+v\n%+v", i, a, got)
		}
	}
}

func TestWave48BoundaryAndMalformedNoLeak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/a", 299, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/b", 300, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/c", 499, `{"type":"ping"}`, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/d", 500, `{"type":"ping"}`, `{}`),
	})
	byEndpoint := map[string]string{}
	for _, e := range entries {
		byEndpoint[e.Endpoint] = e.Verdict
	}
	want := map[string]string{
		"http://h.test/webhooks/a": VerdictUnsignedLookingServe,
		"http://h.test/webhooks/b": VerdictInconclusive,
		"http://h.test/webhooks/c": VerdictRefused,
		"http://h.test/webhooks/d": VerdictInconclusive,
	}
	if !reflect.DeepEqual(byEndpoint, want) {
		t.Fatalf("boundary verdicts = %v, want %v", byEndpoint, want)
	}
	huge := `{"callback_url":"http://10.0.0.9/` + strings.Repeat("x", 1<<20) + `?k=canarysecret"}`
	entries = Analyze([]models.Exchange{
		ex("", "", "", 0, "", ""),
		ex("alice", "POST", "http://user:canarysecret@h.test/webhooks/x?token=canarysecret#canarysecret", 200, `{`, `{}`),
		ex("alice", "POST", "http://h.test/api/subscribe", 201, huge, `{}`),
		ex("alice", "POST", "http://h.test/webhooks/y", 200, strings.Repeat("[", 5000), `{}`),
		ex("alice", "POST", "http://h.test/webhooks/z", 200, "\x00\x01\x02", `{}`),
	})
	for _, e := range entries {
		blob := fmt.Sprintf("%+v", e) + e.Detail()
		if strings.Contains(blob, "canarysecret") {
			t.Fatalf("canary leaked: %s", blob)
		}
	}
	if got := Analyze([]models.Exchange{}); len(got) != 0 {
		t.Fatalf("empty input flagged: %+v", got)
	}
}
