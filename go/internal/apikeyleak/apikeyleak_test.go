package apikeyleak

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Fake, shape-only credentials. None of these is a real
// key; they exist so the prefix shapes can be pinned.
const fakeLabel = "Zq9W8e7R6t5Y4u3I2o1P0aSdF"

// Shape-only fakes are built at runtime, never written
// as full literals: secret scanners flag key-shaped
// strings even when they are obvious fakes (the Google
// fixture taught this on 2026-12-11).
var (
	fakeAWS    = "AKIA" + strings.Repeat("Z", 16)
	fakeGitHub = "ghp_" + strings.Repeat("Z", 36)
	fakeStripe = "sk_live_" + strings.Repeat("Z", 20)
)

// fakeGoogle is built at runtime, not written out as a
// literal: GitHub secret scanning flags the AIza… shape
// even when it is an obvious fake, so the full value must
// never appear in source. It still matches the Google
// pattern (AIza + 35 chars) so the detector is pinned.
var fakeGoogle = "AIza" + strings.Repeat("Z", 35)

func ex(identity, method, url string, status int, reqBody, respBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   reqBody,
		ResponseBody:  respBody,
	}
}

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestProviderPatternsInResponseBody(t *testing.T) {
	for name, tc := range map[string]struct{ body, pattern string }{
		"aws":    {`{"k":"` + fakeAWS + `"}`, PatternAWSAccessKeyID},
		"github": {`{"k":"` + fakeGitHub + `"}`, PatternGitHubToken},
		"gitlab": {`{"k":"glpat-ZZZZZZZZZZZZZZZZZZZZ"}`, PatternGitLabToken},
		"slack":  {`{"k":"xoxb-ZZZZZZZZZZ-ZZZZ"}`, PatternSlackToken},
		"stripe": {`{"k":"` + fakeStripe + `"}`, PatternStripeLiveSecret},
		"google": {`{"k":"` + fakeGoogle + `"}`, PatternGoogleAPIKey},
		"openai": {`{"k":"sk-proj-ZZZZZZZZZZZZZZZZZZZZZZZZ"}`, PatternOpenAISecret},
		"pem":    {"-----BEGIN PRIVATE KEY-----\nZZZZ\n-----END PRIVATE KEY-----", PatternPrivateKeyPEM},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", tc.body),
		})
		if len(entries) != 1 || entries[0].Pattern != tc.pattern ||
			entries[0].Verdict != VerdictResponseBody ||
			entries[0].Location != LocationResponseBody {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
		if strings.Contains(entries[0].Detail(), "ZZZZ") {
			t.Fatalf("%s: value leaked into detail: %s", name, entries[0].Detail())
		}
	}
}

func TestLabelledSecretField(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/settings", 200, "",
			`{"api_key":"`+fakeLabel+`"}`),
	})
	if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret {
		t.Fatalf("entries = %+v", entries)
	}
	// A provider-shaped value under a label is counted
	// once, under its provider pattern.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/settings", 200, "",
			`{"api_key":"`+fakeAWS+`"}`),
	})
	if len(entries) != 1 || entries[0].Pattern != PatternAWSAccessKeyID {
		t.Fatalf("labelled provider entries = %+v", entries)
	}
}

func TestPlaceholdersAndTestKeysIgnored(t *testing.T) {
	for name, body := range map[string]string{
		"stripe test":  `{"k":"sk_test_ZZZZZZZZZZZZZZZZZZZZ"}`,
		"example":      `{"api_key":"example-key-value-123456"}`,
		"redacted":     `{"api_key":"redacted-value-123456789"}`,
		"short label":  `{"api_key":"short"}`,
		"bare token":   `{"token":"` + fakeLabel + `"}`,
		"labelled jwt": `{"access_token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart"}`,
		"benign":       `{"id":42,"name":"thing"}`,
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/x", 200, "", body),
		}); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v, want none", name, entries)
		}
	}
}

func TestCrossIdentityServedVsOwnEcho(t *testing.T) {
	// Alice sends her key; the server echoes it to alice
	// (own echo, quiet) and serves it to bob (cross).
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+fakeAWS+`"}`, `{"api_key":"`+fakeAWS+`"}`),
		ex("bob", "GET", "https://api.example.test/keys/1", 200,
			"", `{"api_key":"`+fakeAWS+`"}`),
	})
	by := verdicts(entries)
	cross, ok := by[VerdictCrossIdentityServed]
	if !ok || !reflect.DeepEqual(cross.Identities, []string{"bob"}) {
		t.Fatalf("cross entry = %+v (all %+v)", cross, entries)
	}
	if _, ok := by[VerdictOwnKeyEcho]; !ok {
		t.Fatalf("own echo missing: %+v", entries)
	}
	if _, ok := by[VerdictRequestBody]; !ok {
		t.Fatalf("request body entry missing: %+v", entries)
	}
	if entries[0].Verdict != VerdictCrossIdentityServed {
		t.Fatalf("loudest first broken: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), fakeAWS) || strings.Contains(e.Endpoint, fakeAWS) {
			t.Fatalf("value leaked: %+v", e)
		}
	}
}

func TestPublicExposureShapes(t *testing.T) {
	// Anonymous recipient.
	entries := Analyze([]models.Exchange{
		ex("anonymous", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+fakeGoogle+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure {
		t.Fatalf("anonymous entries = %+v", entries)
	}
	// Public path segment, named identity.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/public/config", 200, "",
			`{"k":"`+fakeGoogle+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure {
		t.Fatalf("public path entries = %+v", entries)
	}
	// Same value served to two identities, no sender.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+fakeGoogle+`"}`),
		ex("bob", "GET", "https://api.example.test/config", 200, "",
			`{"k":"`+fakeGoogle+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictPublicExposure ||
		entries[0].Hits != 2 ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice", "bob"}) {
		t.Fatalf("shared entries = %+v", entries)
	}
}

func TestKeyInErrorResponse(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/charge", 500, "",
			`{"error":"upstream rejected key `+fakeStripe+`"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictErrorResponse ||
		entries[0].Location != LocationErrorResponse {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestKeyInURLServedAndUnserved(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/data?api_key="+fakeGoogle, 200, "", `{}`),
		ex("alice", "GET", "https://api.example.test/data?api_key="+fakeGoogle, 403, "", `{}`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictURLServed]; !ok {
		t.Fatalf("url served missing: %+v", entries)
	}
	if _, ok := by[VerdictURLUnserved]; !ok {
		t.Fatalf("url unserved missing: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Endpoint, "api_key") || strings.Contains(e.Detail(), fakeGoogle) {
			t.Fatalf("query/value leaked: %+v", e)
		}
		if e.Endpoint != "https://api.example.test/data" {
			t.Fatalf("endpoint = %q", e.Endpoint)
		}
	}
}

func TestGroupingAndDeterminism(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "GET", "https://api.example.test/keys/2", 200, "", `{"k":"`+fakeAWS+`"}`),
		ex("alice", "GET", "https://api.example.test/keys/1", 200, "", `{"k":"`+fakeAWS+`"}`),
		ex("alice", "GET", "https://api.example.test/keys/1", 200, "", `{"k":"`+fakeAWS+`"}`),
	}
	first := Analyze(exchanges)
	// Same value to two identities with no sender: one
	// public-exposure group on the folded template.
	if len(first) != 1 || first[0].Endpoint != "https://api.example.test/keys/{id}" ||
		first[0].Hits != 3 {
		t.Fatalf("entries = %+v", first)
	}
	for i := 0; i < 10; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("not deterministic: %+v vs %+v", got, first)
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("empty input = %+v", got)
	}
}

func TestDetailValueFreeAndSignalWording(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+fakeGitHub+`"}`, `{}`),
		ex("bob", "GET", "https://api.example.test/keys", 200, "",
			`{"k":"`+fakeGitHub+`"}`),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "ghp_") || strings.Contains(e.Detail(), "ZZZZ") {
			t.Fatalf("value/prefix leaked: %s", e.Detail())
		}
	}
	cross := verdicts(entries)[VerdictCrossIdentityServed]
	if !strings.Contains(cross.Detail(), "signal only") ||
		!strings.Contains(cross.Detail(), "fix if confirmed") {
		t.Fatalf("cross detail = %s", cross.Detail())
	}
}
