package shareguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 39 reviewer second pass: chained/top/parent global
// qualifiers and parenthesised calls count; method-param
// and bare for-of bindings shadow; split/hex-escaped
// spellings pass the prefilter; fullwidth identity/method
// aggregate and fullwidth secrets redact; templates fold
// the same ID shapes as the shadow module.

func w39Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w39HTTPS = "https://app.example.test/x"

func TestWave39ChainedAndParenShapes(t *testing.T) {
	for _, body := range []string{
		`<script>globalThis.window.navigator.share({})</script>`,
		`<script>window.self.navigator.share({})</script>`,
		`<script>top.navigator.share({})</script>`,
		`<script>parent.navigator.canShare({})</script>`,
		`<script>globalThis['window'].navigator.share({})</script>`,
		`<script>(navigator.share)({})</script>`,
		`<script>const ok = (window.navigator.canShare)({});</script>`,
		`<script>window['nav'+'igator']['sha'+'re']({})</script>`,
		`<script>window['nav\x69gator']['\x73hare']({})</script>`,
		`<svg><a xlink:href="javascript:navigator.share()">x</a></svg>`,
		// A local `window` does not shadow a chain that
		// reaches the real one through globalThis.
		`<script>let window = {}; globalThis.window.navigator.share({});</script>`,
		`<script>let top = {}; navigator.share({});</script>`,
	} {
		got := w39Verdicts(body, w39HTTPS)
		if got[VerdictShare]+got[VerdictCanShare] != 1 {
			t.Errorf("shape missed %q: %v", body, got)
		}
	}
	for _, body := range []string{
		// Calling foo's return value is not a share call.
		`<script>foo(navigator.share)({});</script>`,
		`<script>foo.window.navigator.share({});</script>`,
		`<script>let top = {navigator:{share(){}}}; top.navigator.share({});</script>`,
		`<script>let parent = {navigator:{share(){}}}; parent.navigator.share({});</script>`,
		// Method parameters and bare for-of bindings shadow.
		`<script>class X{ m(navigator){ navigator.share({}) } }</script>`,
		`<script>const o={m(navigator){ navigator.share({}) }};</script>`,
		`<script>class X{ constructor(window){ window.navigator.share({}) } }</script>`,
		`<script>for (navigator of []) { navigator.share({}) }</script>`,
		`<script>for ({navigator} of []) { navigator.share({}) }</script>`,
	} {
		if got := w39Verdicts(body, w39HTTPS); len(got) != 0 {
			t.Errorf("shadowed/lookalike flagged %q: %v", body, got)
		}
	}
	// Control flow is not a method definition.
	if got := w39Verdicts(`<script>if (navigator) { navigator.share({}) }</script>`, w39HTTPS); got[VerdictShare] != 1 {
		t.Errorf("if-guard missed: %v", got)
	}
	if got := w39Verdicts(`<script>while (navigator) { navigator.share({}); break; }</script>`, w39HTTPS); got[VerdictShare] != 1 {
		t.Errorf("while-guard missed: %v", got)
	}
}

func TestWave39FullwidthAggregationAndSecrets(t *testing.T) {
	body := `<script>navigator.share({})</script>`
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: w39HTTPS, ResponseBody: body},
		{IdentityLabel: "ａｌｉｃｅ", Method: "ｇｅｔ", Status: 200, URL: w39HTTPS, ResponseBody: body},
		{IdentityLabel: "alice|bob", Method: "GET", Status: 200, URL: "https://app.example.test/y", ResponseBody: body},
		{IdentityLabel: "ｓｋ-live-abc123xyz", Method: "GET", Status: 200, URL: "https://app.example.test/z", ResponseBody: body},
		{IdentityLabel: "alice\u009bbob", Method: "GET", Status: 200, URL: "https://app.example.test/w", ResponseBody: body},
	})
	byTemplate := map[string]Entry{}
	for _, e := range got {
		byTemplate[e.Template] = e
		if strings.Contains(e.Detail(), "ｓｋ") || strings.Contains(e.Detail(), "\u009b") {
			t.Errorf("secret/control leak: %q", e.Detail())
		}
	}
	if e := byTemplate["/x"]; e.Hits != 2 || len(e.Identities) != 1 ||
		e.Identities[0] != "alice" || e.Method != "GET" {
		t.Errorf("fullwidth aggregation: %+v", e)
	}
	if e := byTemplate["/y"]; len(e.Identities) != 1 || e.Identities[0] != "alice bob" {
		t.Errorf("pipe label: %+v", e)
	}
	if e := byTemplate["/z"]; len(e.Identities) != 1 || e.Identities[0] != "{redacted}" {
		t.Errorf("fullwidth secret label: %+v", e)
	}
	if e := byTemplate["/w"]; len(e.Identities) != 1 || e.Identities[0] != "alicebob" {
		t.Errorf("C1 control label: %+v", e)
	}
}

func TestWave39TemplateIDShapes(t *testing.T) {
	fold := map[string]string{
		"https://h/users/usr_123":          "/users/{id}",
		"https://h/d/2026-12-17":           "/d/{id}",
		"https://h/d/123-45-6789":          "/d/{id}",
		"https://h/x/~alice":               "/x/{id}",
		"https://h/x/0xdeadbeefcafe":       "/x/{id}",
		"https://h/x/aa:bb:cc:dd:ee:ff":    "/x/{id}",
		"https://h/x/123456.json":          "/x/{id}",
		"https://h/x/id=123456":            "/x/{id}",
		"https://h/x/１２３-４５-６７８９":          "/x/{id}",
		"https://h/x/ｓｋ-abc123":            "/x/{redacted}",
		"https://h/x/bearer:abc123":        "/x/{redacted}",
		"https://h/x/authorization:abc123": "/x/{redacted}",
	}
	for u, want := range fold {
		if got := templateOf(u); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", u, got, want)
		}
	}
	keep := map[string]string{
		"https://h/x/v2":          "/x/v2",
		"https://h/x/oauth2":      "/x/oauth2",
		"https://h/x/sha256":      "/x/sha256",
		"https://h/x/utf-8":       "/x/utf-8",
		"https://h/x/step-1":      "/x/step-1",
		"https://h/x/report.json": "/x/report.json",
		"https://h/x/1.2.3":       "/x/1.2.3",
		"https://h/x/v1.2":        "/x/v1.2",
		"https://h/x/en:us":       "/x/en:us",
		"https://h/x/admin:panel": "/x/admin:panel",
	}
	for u, want := range keep {
		if got := templateOf(u); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", u, got, want)
		}
	}
}
