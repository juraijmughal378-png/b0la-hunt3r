package broadcastguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 43 CY (2026-12-20), reviewer second pass:
// javascript: URLs and iframe srcdoc documents, missing
// handler attributes, Reflect.construct.call/apply/bind
// and frame receiver spellings, literal-only computed
// member names (paren, template interpolation, legacy
// octal escapes), and fullwidth/ideographic-dot loopback
// hosts. Only executable code may flag.

func wave43Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave43FalsePositives(t *testing.T) {
	bodies := []string{
		`<div href="javascript:new BroadcastChannel('x')"></div>`,
		`<a href="https://example.test/?q=new BroadcastChannel('x')">x</a>`,
		`<script src="javascript:new BroadcastChannel('x')"></script>`,
		`<iframe sandbox srcdoc="<script>new BroadcastChannel('x')</script>"></iframe>`,
		`<iframe sandbox="allow-same-origin" srcdoc="<script>new BroadcastChannel('x')</script>"></iframe>`,
		`<textarea><iframe srcdoc="<script>new BroadcastChannel('x')</script>"></iframe></textarea>`,
		`<div onoffline="new BroadcastChannel('x')"></div>`,
		`<script>Reflect.construct.call(null,foo,['x'])</script>`,
		`<script>Reflect.construct.apply(null,[foo,'x'])</script>`,
		`<script>foo.Reflect.construct(BroadcastChannel,['x'])</script>`,
		`<script>new window['Broadcast'+suffix]('x')</script>`,
		"<script>new window[`Broadcast${suffix}`]('x')</script>",
		`<script>new myframes.BroadcastChannel('x')</script>`,
		`<script>new foo.frames[0].BroadcastChannel('x')</script>`,
	}
	for _, body := range bodies {
		if got := wave43Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave43Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave43TruePositives(t *testing.T) {
	bodies := []string{
		`<script>Reflect.construct.call(null,BroadcastChannel,['x'])</script>`,
		`<script>Reflect.construct.apply(null,[BroadcastChannel,['x']])</script>`,
		`<script>Reflect.construct.bind(null,BroadcastChannel,['x'])()</script>`,
		`<script>window.Reflect.construct.call(null,window.BroadcastChannel,['x'])</script>`,
		`<script>new frames.BroadcastChannel('x')</script>`,
		`<script>new frames[0].BroadcastChannel('x')</script>`,
		`<script>new window.frames[1].BroadcastChannel('x')</script>`,
		`<script>new opener.BroadcastChannel('x')</script>`,
		"<script>new window['\\102roadcastChannel']('x')</script>",
		"<script>new window[`Broadcast${'Channel'}`]('x')</script>",
		`<script>new window[('BroadcastChannel')]('x')</script>`,
		`<script>new window['Broadcast'+('Channel')]('x')</script>`,
		`<a href="javascript:new BroadcastChannel('x')">x</a>`,
		"<a href=\"  JaVaScRiPt:\tnew BroadcastChannel('x')\">x</a>",
		`<a href="javascript:new%20BroadcastChannel('x')">x</a>`,
		`<form action="javascript:new BroadcastChannel('x')"></form>`,
		`<input formaction="javascript:new BroadcastChannel('x')">`,
		`<iframe src="javascript:new BroadcastChannel('x')"></iframe>`,
		`<iframe srcdoc="<script>new BroadcastChannel('x')</script>"></iframe>`,
		`<iframe sandbox="allow-scripts" srcdoc="<script>new BroadcastChannel('x')</script>"></iframe>`,
		`<iframe srcdoc="&lt;script&gt;new BroadcastChannel('x')&lt;/script&gt;"></iframe>`,
		`<body onoffline="new BroadcastChannel('x')">`,
		`<body ongamepaddisconnected="new BroadcastChannel('x')">`,
		`<div ondeviceorientation="new BroadcastChannel('x')"></div>`,
		`<div onvisibilitychange="new BroadcastChannel('x')"></div>`,
	}
	for _, body := range bodies {
		if got := wave43Verdicts(body, "https://app.example.test/x"); got[VerdictChannel] == 0 {
			t.Errorf("missed %q: %v", body, got)
		}
	}
}

func TestWave43LoopbackAndAggregation(t *testing.T) {
	body := "<script>new BroadcastChannel('x')</script>"
	for _, u := range []string{
		"http://\uff4cocalhost/x",
		"http://localhost\u3002/x",
		"http://127\u30020\u30020\u30021/x",
		"http://127%EF%BD%A10%EF%BD%A10%EF%BD%A11/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) == 0 {
			t.Errorf("want quiet entry for %q", u)
		}
		for _, e := range got {
			if e.Loud {
				t.Errorf("loopback marked loud for %q: %+v", u, e)
			}
		}
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice\u2066", Method: "G\u061cET", Status: 200, URL: "https://app.example.test/it\u200bems/123", ResponseBody: body},
		{IdentityLabel: "\u2069alice", Method: "get", Status: 201, URL: "https://app.example.test/items/456", ResponseBody: body},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 1 ||
		!strings.Contains(got[0].Template, "/items/") {
		t.Fatalf("format-rune padding split aggregation: %+v", got)
	}
}
