package methodoverride

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(identity, method, url string, status int, headers []models.HeaderRecord, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestHeaders: headers, RequestBody: body}
}

// Wave-7 review 2026-12-26.
func TestReviewDisguisedCarriers(t *testing.T) {
	hdr := func(name string) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: name, Present: true}}
	}
	cases := []struct {
		name    string
		ex      models.Exchange
		verdict string
	}{
		{"math-bold method", reviewEx("alice", "𝐆𝐄𝐓", "https://h.test/notes/1", 200, hdr("x-http-method-override"), ""), VerdictHeaderOnSafe},
		{"bare header", reviewEx("alice", "GET", "https://h.test/notes/1", 200, hdr("method-override"), ""), VerdictHeaderOnSafe},
		{"x-override-method", reviewEx("alice", "GET", "https://h.test/notes/1", 200, hdr("x-override-method"), ""), VerdictHeaderOnSafe},
		{"matrix param", reviewEx("alice", "GET", "https://h.test/notes/1;_method=DELETE", 200, nil, ""), VerdictMutatingTunnel},
		{"form tunnel field", reviewEx("alice", "POST", "https://h.test/notes/1", 200, nil, "http_method_override=DELETE"), VerdictMutatingTunnel},
		{"fullwidth verb", reviewEx("alice", "GET", "https://h.test/notes/1?_method=ＤＥＬＥＴＥ", 200, nil, ""), VerdictMutatingTunnel},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{tc.ex})
		if len(entries) != 1 || entries[0].Verdict != tc.verdict || !entries[0].Loud {
			t.Errorf("%s: got %+v, want one loud %s", tc.name, entries, tc.verdict)
		}
	}
	// Positive control: plain safe tunnel stays quiet.
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "POST", "https://h.test/notes/1?_method=GET", 200, nil, "")})
	if len(entries) != 1 || entries[0].Verdict != VerdictSafeTunnel || entries[0].Loud {
		t.Errorf("safe tunnel control: %+v", entries)
	}
}

func TestReviewOriginPoolingAndSplitting(t *testing.T) {
	mk := func(id, url string) models.Exchange {
		return reviewEx(id, "GET", url+"?_method=DELETE", 200, nil, "")
	}
	// Homograph host must not pool with the Latin host.
	entries := Analyze([]models.Exchange{
		mk("alice", "https://example.com/notes/1"),
		mk("bob", "https://еxample.com/notes/1"), // Cyrillic e
	})
	if len(entries) != 2 {
		t.Errorf("homograph pooling: got %d entries %+v, want 2", len(entries), entries)
	}
	// Punycode and unicode spellings of one host pool.
	entries = Analyze([]models.Exchange{
		mk("alice", "https://xn--mnchen-3ya.de/notes/1"),
		mk("bob", "https://münchen.de/notes/1"),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Errorf("punycode split: %+v, want one entry 2 hits", entries)
	}
	// inet_aton loopback pools with 127.0.0.1.
	entries = Analyze([]models.Exchange{
		mk("alice", "http://2130706433/notes/1"),
		mk("bob", "http://127.0.0.1/notes/1"),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Errorf("aton split: %+v, want one entry 2 hits", entries)
	}
}

func TestReviewLabelAndDetailHonesty(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("whsec_abc123secret", "GET", "https://h.test/notes/alice@intranet?_method=DELETE", 200, nil, ""),
		reviewEx("alice,bob", "GET", "https://h.test/notes/%34%32?_method=DELETE", 200, nil, ""),
	})
	for _, e := range entries {
		d := e.Detail()
		for _, leak := range []string{"whsec_abc123secret", "alice@intranet", "alice,bob", "%34%32"} {
			if strings.Contains(d, leak) || strings.Contains(e.Template, leak) {
				t.Errorf("leak %q in %+v / %s", leak, e, d)
			}
		}
	}
	hand := Entry{Template: "/notes/1", Method: "GET", Verdict: VerdictMutatingTunnel,
		Hits: -3, Identities: []string{"alice", "alice"}, Statuses: []int{200, 200},
		Targets: []string{"DELETE", "DELETE"}}
	d := hand.Detail()
	if strings.Contains(d, "-3") || strings.Contains(d, "alice, alice") ||
		strings.Contains(d, "200, 200") || strings.Contains(d, "DELETE, DELETE") {
		t.Errorf("hand-built Detail inflates: %s", d)
	}
}
