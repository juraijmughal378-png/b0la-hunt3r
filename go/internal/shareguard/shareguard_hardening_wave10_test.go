package shareguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave10 Z3: credential/markup values riding in the
// method, identity label or path must never print;
// browser URL spellings of an http page must still fire
// the loud verdict; bind/Reflect spellings count.
func TestWave10SecretsAndMarkupNeverPrinted(t *testing.T) {
	body := `<script>navigator.share({})</script>`
	got := Analyze([]models.Exchange{
		{Method: "Bearer sk_live_abcdefghijklmnopqrst", Status: 200,
			URL:           "https://ex.example/a/alice@example.com",
			IdentityLabel: "alice@example.com", ResponseBody: body},
		{Method: "GET", Status: 200,
			URL:           "https://ex.example/user:hunter2pass/x",
			IdentityLabel: "sk_live_abcdefghijklmnopqrst",
			ResponseBody:  body},
		{Method: "GET", Status: 200,
			URL:           "https://ex.example/%3Cscript%3Ealert(1)",
			IdentityLabel: "<img src=x onerror=alert(1)>",
			ResponseBody:  body},
	})
	if len(got) == 0 {
		t.Fatal("no entries")
	}
	for _, e := range got {
		joined := e.Method + e.Template + e.Detail() +
			strings.Join(e.Identities, ",")
		for _, bad := range []string{"sk_live", "alice@example.com",
			"hunter2pass", "<script>", "<img", "onerror", "BEARER"} {
			if strings.Contains(joined, bad) {
				t.Errorf("entry %+v leaks %q", e, bad)
			}
		}
	}
	// Hand-built hostile entry: Detail escapes markup.
	detail := Entry{Method: "GET", Template: "/<b>x</b>",
		Verdict: VerdictShare, Hits: 1,
		Identities: []string{"<i>alice</i>"},
		Shapes:     []string{"navigator.share"}}.Detail()
	if strings.Contains(detail, "<b>") || strings.Contains(detail, "<i>") {
		t.Errorf("detail injects markup: %q", detail)
	}
}

func TestWave10BrowserURLSpellingsLoud(t *testing.T) {
	body := `<script>navigator.share({})</script>`
	for _, raw := range []string{
		`http:\\evil.example\page`,
		"ht\ttp://evil.example/page",
		"  http://evil.example/page",
		"http:evil.example/page",
		"http:///evil.example/page",
	} {
		got := Analyze([]models.Exchange{ex(raw, body)})
		if len(got) != 1 || got[0].Verdict != VerdictInsecureContext ||
			!got[0].Loud {
			t.Errorf("%q = %+v, want loud insecure", raw, got)
		}
	}
	// The same spellings on loopback stay quiet.
	got := Analyze([]models.Exchange{ex(`http:\\127.0.0.1\page`, body)})
	if len(got) != 1 || got[0].Loud {
		t.Errorf("loopback backslash = %+v, want quiet", got)
	}
}

func TestWave10BindAndReflectShapes(t *testing.T) {
	for _, body := range []string{
		`<script>navigator.share.bind(navigator)({})</script>`,
		`<script>Reflect.apply(navigator.share, navigator, [{}])</script>`,
		`<script>Reflect.get(navigator, 'canShare')</script>`,
		`<script>Reflect.get(window.navigator, 'sha' + 're')</script>`,
	} {
		if got := Analyze([]models.Exchange{
			ex("https://app.example.test/x", body)}); len(got) != 1 {
			t.Errorf("%s = %+v, want one entry", body, got)
		}
	}
	// Shadowed Reflect / navigator stay inert.
	for _, body := range []string{
		`<script>const Reflect = {}; Reflect.apply(navigator.share, navigator, [])</script>`,
		`<script>let navigator = {}; Reflect.apply(navigator.share, navigator, [])</script>`,
		`<script>navigator.share.bindX(navigator)({})</script>`,
	} {
		if got := Analyze([]models.Exchange{
			ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s = %+v, want inert", body, got)
		}
	}
}

func TestWave10TemplateBoundsAndDotSegments(t *testing.T) {
	body := `<script>navigator.share({})</script>`
	got := Analyze([]models.Exchange{
		ex("https://app.example.test/a/b/../items/12345", body),
	})
	if len(got) != 1 || got[0].Template != "/a/items/{id}" {
		t.Errorf("dot-segment template = %+v", got)
	}
	long := "https://app.example.test/" +
		strings.Repeat("segment/", 60) + "end"
	got = Analyze([]models.Exchange{ex(long, body)})
	if len(got) != 1 || len([]rune(got[0].Template)) > 512 ||
		!strings.HasSuffix(got[0].Template, "/…") {
		t.Errorf("long template unbounded: %+v", got)
	}
}
