package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func modelsExchangeURL(rawURL, respBody string) []models.Exchange {
	return []models.Exchange{
		ex("alice", "GET", rawURL, 200, "", respBody),
	}
}

func modelsExchangeURL2(urlA, urlB, respBody string) []models.Exchange {
	return []models.Exchange{
		ex("alice", "GET", urlA, 200, "", respBody),
		ex("alice", "GET", urlB, 200, "", respBody),
	}
}

// Review 2026-12-26: fragment keys never sent, labelled
// field disguises, scheme-blind port pooling across
// origins, and a webhook credential shape. Fake values
// are built at runtime, never written as full literals.

func TestReview20261226FragmentKeyNotServed(t *testing.T) {
	// A URL fragment is never sent to the server, so a
	// key carried only there was not in the served URL.
	entries := Analyze(modelsExchangeURL(
		"https://api.example.test/me#key="+fakeGitHub, ""))
	if len(entries) != 0 {
		t.Fatalf("fragment-only key inventoried: %+v", entries)
	}
	// Positive control: the same key in the query is.
	entries = Analyze(modelsExchangeURL(
		"https://api.example.test/me?key="+fakeGitHub, ""))
	if len(entries) != 1 || entries[0].Verdict != VerdictURLServed {
		t.Fatalf("query key entries = %+v, want key_in_url_served", entries)
	}
	if strings.Contains(entries[0].Detail(), fakeGitHub) {
		t.Fatalf("detail leaks key: %s", entries[0].Detail())
	}
}

func TestReview20261226LabelledFieldDisguises(t *testing.T) {
	for _, body := range []string{
		`{"api.key":"` + fakeLabel + `"}`,
		`{"api key":"` + fakeLabel + `"}`,
		`{"accessKey":"` + fakeLabel + `"}`,
		`{"auth_key":"` + fakeLabel + `"}`,
	} {
		entries := Analyze(modelsExchangeURL(
			"https://api.example.test/settings", body))
		if len(entries) != 1 || entries[0].Pattern != PatternLabelledSecret ||
			entries[0].Verdict != VerdictResponseBody {
			t.Fatalf("body %s: entries = %+v, want labelled secret served", body, entries)
		}
		if strings.Contains(entries[0].Detail(), fakeLabel) {
			t.Fatalf("detail leaks value: %s", entries[0].Detail())
		}
	}
}

func TestReview20261226SchemeBlindPortPooling(t *testing.T) {
	// https://host:80 and https://host are different
	// origins; only the scheme's own default port folds.
	body := `{"k":"` + fakeGitHub + `"}`
	entries := Analyze(modelsExchangeURL2(
		"https://api.example.test/settings",
		"https://api.example.test:80/settings", body))
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 unpooled origins", entries)
	}
	// Positive control: the https default port pools.
	entries = Analyze(modelsExchangeURL2(
		"https://api.example.test/settings",
		"https://api.example.test:443/settings", body))
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("default-port entries = %+v, want 1 pooled, 2 hits", entries)
	}
}

func TestReview20261226SlackWebhookShape(t *testing.T) {
	secret := "Xq9W8e7R6t5Y4u3I2o1P0aSd"
	webhook := "https://hooks.slack.com/services/" +
		"T0123ABCD/" + "B4567EFGH/" + secret
	entries := Analyze(modelsExchangeURL(
		"https://api.example.test/settings",
		`{"hook":"`+webhook+`"}`))
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody {
		t.Fatalf("entries = %+v, want webhook served in response body", entries)
	}
	if strings.Contains(entries[0].Detail(), secret) {
		t.Fatalf("detail leaks webhook secret: %s", entries[0].Detail())
	}
}
