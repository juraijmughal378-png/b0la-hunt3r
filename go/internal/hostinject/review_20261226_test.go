package hostinject

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: nested/CGI host-param spellings
// evaded judgement and a Cyrillic identity twin split
// grouping. (Homoglyph wire names stay quiet by pin:
// the server does not see "host".)
func TestReviewDisguisedSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"https://app.example.test/reset?config[host]=evil.example.test",
		"https://app.example.test/reset?config.host=evil.example.test",
		"https://app.example.test/reset?http_x_forwarded_host=evil.example.test",
		"https://app.example.test/reset?redirect_host=evil.example.test",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200)}))
		if e.Verdict != VerdictHostParamServed {
			t.Fatalf("%s: %+v", rawURL, e)
		}
	}
	// Cyrillic-twin identity pools with the plain spelling.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
		ex("\u0430lice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if len(e.Identities) != 1 || e.Hits != 2 {
		t.Fatalf("identity twin split: %+v", e)
	}
}

// Review 2026-12-26: multipart host fields evaded the
// body scan.
func TestReviewBodyShapes(t *testing.T) {
	multipart := "--b\r\nContent-Disposition: form-data; name=\"host\"\r\n\r\n" +
		"evil.example.test\r\n--b--\r\n"
	for _, body := range []string{
		multipart,
		`{"config": {"host": "evil.example.test"}}`, // positive control
	} {
		e := only(t, Analyze([]models.Exchange{
			exBody("alice", "POST", "https://app.example.test/reset", 200, body),
		}))
		if e.Param != "host" {
			t.Fatalf("body %q: %+v", body, e)
		}
	}
	// Null / empty still do not count.
	if entries := Analyze([]models.Exchange{
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"host": null}`),
	}); len(entries) != 0 {
		t.Fatalf("null host counted: %+v", entries)
	}
}

// Review 2026-12-26: hand-built Detail printed method,
// endpoint, param and identities verbatim — a secret in
// any of them leaked.
func TestReviewDetailScrubsHandBuilt(t *testing.T) {
	e := Entry{
		Method: "ghp_secretvalue123", Verdict: VerdictHostParamServed,
		Endpoint:   "https://alice:p4ssw0rd-value@ghp_secretvalue123.example.test/reset?token=sekrit-value",
		Param:      "ghp_secretvalue123",
		Identities: []string{"ghp_secretvalue123", "alice", "alice"},
		Hits:       -3, Statuses: []int{200},
	}
	d := e.Detail()
	for _, leak := range []string{"ghp_secretvalue123", "p4ssw0rd-value", "sekrit-value", "-3"} {
		if strings.Contains(d, leak) {
			t.Fatalf("detail leaked %q: %q", leak, d)
		}
	}
	if strings.Count(d, "alice") != 1 {
		t.Fatalf("detail identity inflation: %q", d)
	}
	// Positive control: a genuine entry still explains itself.
	good := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 200),
	}))
	if !strings.Contains(good.Detail(), `"host"`) ||
		!strings.Contains(good.Detail(), "https://app.example.test/reset") {
		t.Fatalf("genuine detail broken: %q", good.Detail())
	}
}

// Review 2026-12-26: punycode and unicode spellings of
// one host split into two entries; an over-long path
// segment printed its first 128 runes instead of folding.
func TestReviewOriginPoolingAndLongSegment(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://xn--bcher-kva.example.test/reset?host=evil.example.test", 200),
		ex("alice", "GET", "https://bücher.example.test/reset?host=evil.example.test", 200),
	}))
	if e.Hits != 2 {
		t.Fatalf("punycode/unicode split: %+v", e)
	}
	long := strings.Repeat("a", 200)
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/"+long+"/reset?host=evil.example.test", 200),
	}))
	if strings.Contains(e.Endpoint, strings.Repeat("a", 64)) {
		t.Fatalf("long segment printed verbatim prefix: %q", e.Endpoint)
	}
}
