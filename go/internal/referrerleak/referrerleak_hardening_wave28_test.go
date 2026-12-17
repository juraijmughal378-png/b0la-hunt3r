package referrerleak

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 28 (2026-12-17).

func wave28Ex(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

const wave28CDN = `<script src="https://cdn.example.net/x.js"></script>`

// An empty sensitive value leaks nothing: ?token and ?token=
// carry no credential for a Referer to hand over (the matrix
// form already required a value). A later duplicate with a
// real value still counts.
func TestWave28EmptySensitiveValueNotFlagged(t *testing.T) {
	for _, rawURL := range []string{
		"https://app.example.test/reset?token",
		"https://app.example.test/reset?token=",
		"https://app.example.test/reset?x=1&reset_token=&sid",
		"https://app.example.test/reset?token=;x=1",
	} {
		if got := Analyze([]models.Exchange{wave28Ex(rawURL, wave28CDN)}); len(got) != 0 {
			t.Errorf("url %s flagged %+v, want no entry for empty value", rawURL, got)
		}
	}
	got := Analyze([]models.Exchange{wave28Ex(
		"https://app.example.test/reset?token=&token=FAKEVALUE28", wave28CDN)})
	if len(got) != 1 || got[0].Verdict != VerdictSensitiveCrossOrigin {
		t.Fatalf("duplicate with real value = %+v", got)
	}
	if strings.Contains(got[0].Detail(), "FAKEVALUE28") {
		t.Fatalf("value leaked: %s", got[0].Detail())
	}
}

// Control and bidi-format characters in recorded fields
// (identity, method, encoded parameter name) must not forge
// report lines or visually reorder Detail text.
func TestWave28DetailFoldsControlAndBidi(t *testing.T) {
	ex := wave28Ex("https://app.example.test/reset?%0Atoken=FAKEVALUE28", wave28CDN)
	ex.IdentityLabel = "alice\nforged\u202eevil\x1b[31m"
	ex.Method = "GET\nforged"
	got := Analyze([]models.Exchange{ex})
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	detail := got[0].Detail()
	if strings.ContainsAny(detail, "\n\r\x1b\u202e") {
		t.Fatalf("detail carries control/bidi characters: %q", detail)
	}
	if strings.Contains(detail, "FAKEVALUE28") {
		t.Fatalf("value leaked: %q", detail)
	}
	for _, p := range got[0].Params {
		if strings.ContainsAny(p, "\n\r\x1b") {
			t.Fatalf("param name carries controls: %q", p)
		}
	}
}

// Fragments never ride in a Referer and userinfo is stripped
// from it, so neither counts; a percent-encoded sensitive
// name is still the sensitive name the server sees.
func TestWave28FragmentUserinfoAndEncodedNames(t *testing.T) {
	for _, rawURL := range []string{
		"https://app.example.test/reset#token=FAKEVALUE28",
		"https://user:FAKEVALUE28@app.example.test/reset",
		"https://app.example.test/reset?token%00=FAKEVALUE28",
		"https://app.example.test/reset?toke=FAKEVALUE28",
	} {
		if got := Analyze([]models.Exchange{wave28Ex(rawURL, wave28CDN)}); len(got) != 0 {
			t.Errorf("url %s flagged %+v", rawURL, got)
		}
	}
	got := Analyze([]models.Exchange{wave28Ex(
		"https://app.example.test/reset?%74oken=FAKEVALUE28", wave28CDN)})
	if len(got) != 1 || got[0].Verdict != VerdictSensitiveCrossOrigin {
		t.Fatalf("encoded name = %+v", got)
	}
}

// Origin comparison: scheme downgrade on the same host is
// cross-origin; explicit default port (even zero-padded) and
// a trailing dot are the same origin. Subresource userinfo
// never reaches the recorded host list.
func TestWave28OriginConfusionAndUserinfoHost(t *testing.T) {
	page := "https://app.example.test/reset?token=FAKEVALUE28"
	same := []string{
		`<script src="https://app.example.test:0443/x.js"></script>`,
		`<script src="https://app.example.test./x.js"></script>`,
		`<script src="//app.example.test/x.js"></script>`,
	}
	for _, body := range same {
		got := Analyze([]models.Exchange{wave28Ex(page, body)})
		for _, e := range got {
			if e.Verdict == VerdictSensitiveCrossOrigin {
				t.Errorf("same-origin body %s convicted: %+v", body, got)
			}
		}
	}
	cross := `<script src="http://app.example.test/x.js"></script>` +
		`<img src="https://user:FAKESECRET28@cdn.example.net/p.png">`
	got := Analyze([]models.Exchange{wave28Ex(page, cross)})
	if len(got) != 1 || got[0].Verdict != VerdictSensitiveCrossOrigin {
		t.Fatalf("cross-origin entries = %+v", got)
	}
	if strings.Contains(got[0].Detail(), "FAKESECRET28") ||
		strings.Contains(got[0].Detail(), "user") {
		t.Fatalf("userinfo leaked: %s", got[0].Detail())
	}
	if !reflect.DeepEqual(got[0].Hosts, []string{"app.example.test", "cdn.example.net"}) {
		t.Fatalf("hosts = %v", got[0].Hosts)
	}
}

// A data: srcset candidate contains a comma; naive comma
// splitting invents a relative candidate that resolves
// against a cross-origin <base> and fabricates a load that
// never happens. Real srcset candidates still count.
func TestWave28SrcsetDataURIWithCrossOriginBase(t *testing.T) {
	page := "https://app.example.test/reset?token=FAKEVALUE28"
	body := `<base href="https://cdn.example.net/">` +
		`<img srcset="data:image/png;base64,iVBORFAKE 1x">`
	got := Analyze([]models.Exchange{wave28Ex(page, body)})
	for _, e := range got {
		if e.Verdict == VerdictSensitiveCrossOrigin {
			t.Fatalf("data URI srcset fabricated cross-origin load: %+v", got)
		}
	}
	body = `<img srcset="data:image/png;base64,iVBORFAKE 1x, https://cdn.example.net/p.png 2x">`
	got = Analyze([]models.Exchange{wave28Ex(page, body)})
	if len(got) != 1 || got[0].Verdict != VerdictSensitiveCrossOrigin {
		t.Fatalf("real srcset candidate missed: %+v", got)
	}
}

// Determinism, input immutability, status boundaries and a
// body past the scan cap.
func TestWave28DeterministicBoundariesAndHugeBody(t *testing.T) {
	exchanges := []models.Exchange{
		wave28Ex("https://app.example.test/reset?token=FAKEVALUE28", wave28CDN),
		wave28Ex("https://app.example.test/reset?token=FAKEVALUE28", wave28CDN),
	}
	before := append([]models.Exchange(nil), exchanges...)
	first := Analyze(exchanges)
	for i := 0; i < 20; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatal("Analyze mutated its input")
	}
	if len(first) != 1 || first[0].Hits != 2 {
		t.Fatalf("aggregation = %+v", first)
	}
	for _, status := range []int{0, 100, 199, 300, 404, -1} {
		ex := wave28Ex("https://app.example.test/reset?token=FAKEVALUE28", wave28CDN)
		ex.Status = status
		if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
			t.Errorf("status %d flagged %+v", status, got)
		}
	}
	huge := strings.Repeat("<p>filler</p>", 40000) + wave28CDN
	got := Analyze([]models.Exchange{wave28Ex(
		"https://app.example.test/reset?token=FAKEVALUE28", huge)})
	if len(got) != 1 || got[0].Verdict != VerdictSensitiveURL {
		t.Fatalf("past-cap body = %+v, want quiet sensitive-url only", got)
	}
}
