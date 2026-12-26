package downloadguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func reviewEx(method, url, label, body string) models.Exchange {
	return models.Exchange{Method: method, URL: url, IdentityLabel: label,
		Status: 200, ResponseBody: body}
}

const reviewBody = `<html><a download href="/file.zip">get</a></html>`

func TestReviewDownloadIdentityMethodOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("GET", "https://app.test/page", "whsec_abc123secret", reviewBody),
		reviewEx("GET", "https://app.test/page", "alice,bob", reviewBody),
		reviewEx("GET", "https://app.test/page", "alice@localhost", reviewBody),
		reviewEx("GET", "https://app.test/page", "password=hunter2x", reviewBody),
		reviewEx("𝐆𝐄𝐓", "https://app.test/page", "𝐚𝐥𝐢𝐜𝐞", reviewBody),
		reviewEx("GET", "https://app.test/page", "alice", reviewBody),
		reviewEx("GET", "https://other.test/page", "alice", reviewBody),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%d (origin pooling?) %+v", len(entries), entries)
	}
	for _, e := range entries {
		joined := strings.Join(e.Identities, ",") + e.Detail()
		for _, leak := range []string{"whsec_", "alice,bob", "alice@localhost", "hunter2x", "𝐚", "𝐆"} {
			if strings.Contains(joined, leak) {
				t.Errorf("leak/split %q in %q", leak, joined)
			}
		}
	}
}

func TestReviewDownloadSegmentsHostAndDetail(t *testing.T) {
	entries := Analyze([]models.Exchange{
		reviewEx("GET", "https://app.test/usr_41/alice@localhost/whsec_abc123/page", "alice", reviewBody),
		// Punycode spelling of the page host is same-origin.
		reviewEx("GET", "https://münchen.test/page", "alice",
			`<html><a download href="https://xn--mnchen-3ya.test/file.zip">get</a></html>`),
		// Homograph host is cross-origin, never pooled.
		reviewEx("GET", "https://app.test/page", "alice",
			"<html><a download href=\"https://аpp.test/file.zip\">get</a></html>"),
	})
	for _, e := range entries {
		for _, leak := range []string{"usr_41", "alice@localhost", "whsec_"} {
			if strings.Contains(e.Template, leak) {
				t.Errorf("segment leak %q in %q", leak, e.Template)
			}
		}
		if e.Template == "/page" && e.Verdict == VerdictCrossOriginDownload {
			// only the homograph one may be cross-origin;
			// checked by count below
		}
	}
	cross := 0
	for _, e := range entries {
		if e.Verdict == VerdictCrossOriginDownload {
			cross += e.Hits
		}
	}
	if cross != 1 {
		t.Errorf("cross-origin hits=%d entries=%+v", cross, entries)
	}
	hand := Entry{Template: "/usr_41", Method: "whsec_abc123", Verdict: "bogus",
		Identities: []string{"alice", "alice"}, Hits: -3,
		Statuses: []int{200, 200, 99999}, Shapes: []string{"whsec_abc123"}}
	d := hand.Detail()
	for _, leak := range []string{"whsec_", "usr_41", "-3", "99999", "same-origin download"} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leak/claim %q in %q", leak, d)
		}
	}
	ok := Entry{Template: "/page", Method: "GET", Verdict: VerdictDownloadDowngrade,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
		Shapes: []string{"href:http-downgrade"}}
	if !strings.Contains(ok.Detail(), "downgrades https to http") {
		t.Errorf("positive control lost: %q", ok.Detail())
	}
}
