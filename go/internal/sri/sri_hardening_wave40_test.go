package sri

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 40 reviewer second pass: homograph hosts, recorded
// host spellings, <source>/<track> parentage, @charset
// position, non-http pages, hand-built Detail bounds.

// A Cyrillic homograph host is a different host a browser
// loads from: folding it to the Latin spelling read a
// homograph CDN as same-origin and a homograph localhost
// as loopback.
func TestWave40HomographHostIsCrossOrigin(t *testing.T) {
	got := Analyze([]models.Exchange{page(
		"<script src=\"https://\u0430pp.example.test/x.js\"></script>")})
	if len(got) != 1 || got[0].Verdict != VerdictScriptNoIntegrity || !got[0].Loud {
		t.Fatalf("homograph script = %+v, want loud cross-origin", got)
	}
	if len(got[0].Hosts) != 1 || got[0].Hosts[0] == "app.example.test" {
		t.Fatalf("homograph host recorded folded: %+v", got[0].Hosts)
	}
	got = Analyze([]models.Exchange{page(
		"<img src=\"http://l\u043ecalhost/p.png\">")})
	if len(got) != 1 || got[0].Verdict != VerdictMixedPassive {
		t.Fatalf("homograph localhost img = %+v, want mixed passive", got)
	}
}

// One host, one recorded spelling: trailing-dot and
// punycode/unicode spellings must not split the host list.
func TestWave40RecordedHostOneSpelling(t *testing.T) {
	got := Analyze([]models.Exchange{page(
		`<script src="https://cdn.example.net./x.js"></script>` +
			`<script src="https://cdn.example.net/y.js"></script>`)})
	if len(got) != 1 || len(got[0].Hosts) != 1 ||
		got[0].Hosts[0] != "cdn.example.net" {
		t.Fatalf("trailing-dot hosts = %+v", got)
	}
	got = Analyze([]models.Exchange{page(
		`<script src="https://münchen.de/x.js"></script>` +
			`<script src="https://xn--mnchen-3ya.de/y.js"></script>`)})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Hosts) != 1 {
		t.Fatalf("punycode/unicode hosts = %+v, want one host", got)
	}
}

// <source> loads only as a <picture> child (srcset) or a
// <video>/<audio> child (src); <track> only under
// video/audio. Stray and wrong-parent spellings load
// nothing.
func TestWave40SourceTrackParentage(t *testing.T) {
	quiet := []string{
		`<source src="http://img.example.net/p.png">`,
		`<source srcset="http://img.example.net/p.png">`,
		`<video><source srcset="http://img.example.net/p.png"></video>`,
		`<picture><source src="http://img.example.net/p.png"></picture>`,
		`<div><source srcset="http://img.example.net/p.png"></div>`,
		`<track src="http://img.example.net/t.vtt">`,
		`<picture><track src="http://img.example.net/t.vtt"></picture>`,
	}
	for _, body := range quiet {
		if got := Analyze([]models.Exchange{page(body)}); len(got) != 0 {
			t.Errorf("inert carrier %q = %+v, want silence", body, got)
		}
	}
	loaded := []string{
		`<picture><source srcset="http://img.example.net/p.png"></picture>`,
		`<video><source src="http://img.example.net/v.mp4"></video>`,
		`<audio><source src="http://img.example.net/a.mp3"></audio>`,
		`<video><track src="http://img.example.net/t.vtt"></video>`,
		`<picture/><source srcset="http://img.example.net/p.png">`,
	}
	for _, body := range loaded {
		got := Analyze([]models.Exchange{page(body)})
		if len(got) != 1 || got[0].Verdict != VerdictMixedPassive {
			t.Errorf("loaded carrier %q = %+v, want mixed passive", body, got)
		}
	}
}

// @charset counts only once and before every other rule;
// a second or late @charset is an unknown at-rule and the
// @import after it is dropped by the browser.
func TestWave40CharsetPosition(t *testing.T) {
	for _, body := range []string{
		`<style>@charset "utf-8"; @charset "utf-8"; @import "https://cdn.example.net/x.css";</style>`,
		`<style>@layer a; @charset "utf-8"; @import "https://cdn.example.net/x.css";</style>`,
		`<style>@import "https://cdn.example.net/a.css"; @charset "utf-8"; @import "https://cdn.example.net/x.css";</style>`,
	} {
		got := Analyze([]models.Exchange{page(body)})
		for _, e := range got {
			if len(e.Hosts) > 0 && e.Hits > 1 {
				t.Errorf("%q hits = %+v, want at most the first import", body, got)
			}
		}
		if strings.Contains(body, "a.css") && (len(got) != 1 || got[0].Hits != 1) {
			t.Errorf("%q = %+v, want only the first import", body, got)
		}
		if !strings.Contains(body, "a.css") && len(got) != 0 {
			t.Errorf("%q = %+v, want silence", body, got)
		}
	}
	got := Analyze([]models.Exchange{page(
		`<style>@charset "utf-8"; @layer a; @import "https://cdn.example.net/x.css";</style>`)})
	if len(got) != 1 || got[0].Verdict != VerdictStyleNoIntegrity {
		t.Fatalf("leading charset+layer import = %+v, want style verdict", got)
	}
}

// Only an http(s) page loads subresources; an ftp/ws
// recording carrying HTML shapes is not a served page.
func TestWave40NonHTTPPageQuiet(t *testing.T) {
	for _, rawURL := range []string{
		"ftp://app.example.test/page", "ws://app.example.test/page",
		"file://app.example.test/page",
	} {
		ex := page(`<script src="https://cdn.example.net/x.js"></script>`)
		ex.URL = rawURL
		if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
			t.Errorf("page %q = %+v, want silence", rawURL, got)
		}
	}
}

// A hand-built entry must not render unbounded lists or a
// negative hit count into a report line.
func TestWave40HandBuiltDetailBounded(t *testing.T) {
	e := Entry{Template: "/x", Method: "GET",
		Verdict: VerdictScriptNoIntegrity, Hits: -3,
		Identities: make([]string, 1000),
		Hosts:      make([]string, 1000),
		Statuses:   make([]int, 1000)}
	for i := range e.Identities {
		e.Identities[i] = "alice"
		e.Hosts[i] = "cdn.example.net"
		e.Statuses[i] = 200
	}
	d := e.Detail()
	if len(d) > 4096 || !strings.Contains(d, "0 hit(s)") {
		t.Fatalf("hand-built detail unbounded/negative: len=%d %.80q", len(d), d)
	}
}
