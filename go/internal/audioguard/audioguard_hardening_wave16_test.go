package audioguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 16: shadowed constructor/global names,
// destructured and chained aliases, logical-assignment
// alias lifetime, fullwidth loopback spellings, and
// label/template line-injection.

func wave16Hits(body, rawURL string) int {
	hits := 0
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		hits += e.Hits
	}
	return hits
}

func TestWave16ShadowedNamesQuiet(t *testing.T) {
	for _, body := range []string{
		`<script>const AudioContext=class{};new AudioContext()</script>`,
		`<script>function f(AudioContext){new AudioContext()}</script>`,
		`<script>const f=AudioContext=>new AudioContext()</script>`,
		`<script>const f=(OfflineAudioContext)=>new OfflineAudioContext(1,1,1)</script>`,
		`<script>const {x:AudioContext}=foo;new AudioContext()</script>`,
		`<script>const [AudioContext]=[foo];new AudioContext()</script>`,
		`<script>const window={AudioContext:class{}};new window.AudioContext()</script>`,
		`<script>const window={AudioContext:class{}};const AC=window.AudioContext;new AC()</script>`,
		`<script>const Reflect={construct:(c,a)=>new c()};Reflect.construct(AudioContext,[])</script>`,
		`<script>const window={};const {AudioContext:AC}=window;new AC()</script>`,
		`<script>new AudioContext?.()</script>`,
	} {
		if hits := wave16Hits(body, "https://app.example.test/x"); hits != 0 {
			t.Errorf("shadowed/invalid shape counted %d: %s", hits, body)
		}
	}
	// A shadowed qualifier does not hide the bare global.
	if hits := wave16Hits(
		`<script>const window={};new AudioContext()</script>`,
		"https://app.example.test/x"); hits != 1 {
		t.Errorf("bare ctor under window shadow: hits=%d, want 1", hits)
	}
	// A renamed destructure key does not shadow the ctor.
	if hits := wave16Hits(
		`<script>const {AudioContext:AC}=foo;new AudioContext()</script>`,
		"https://app.example.test/x"); hits != 1 {
		t.Errorf("renamed key shadowed ctor: hits=%d, want 1", hits)
	}
}

func TestWave16RealAliasesStillCount(t *testing.T) {
	cases := []struct {
		body string
		hits int
	}{
		// Declared from the real constructor: counted once,
		// via alias tracking, not twice.
		{`<script>const AudioContext=window.AudioContext;new AudioContext()</script>`, 1},
		{`<script>const {AudioContext}=window;new AudioContext()</script>`, 1},
		{`<script>const {AudioContext:AC}=globalThis;new AC()</script>`, 1},
		{`<script>const {OfflineAudioContext:OC=fb}=self;new OC(1,1,1)</script>`, 1},
		// Chained assignment binds both names.
		{`<script>let A;let B=A=AudioContext;new A();new B()</script>`, 2},
		{`<script>let A,B=A=OfflineAudioContext;new A(1,1,1);new B(1,1,1)</script>`, 2},
		{`<script>Reflect.construct((AudioContext),[])</script>`, 1},
		{`<script>const AC=AudioContext;Reflect.construct?.(AC,[])</script>`, 1},
		{`<script>const c=new AudioContext ? a : b</script>`, 1},
		// ||= and ??= keep a tracked constructor; &&= replaces it.
		{`<script>let AC=AudioContext;AC||=makeCtx;new AC()</script>`, 1},
		{`<script>let AC=AudioContext;AC??=makeCtx;new AC()</script>`, 1},
		{`<script>let AC=AudioContext;AC&&=makeCtx;new AC()</script>`, 0},
	}
	for _, c := range cases {
		if hits := wave16Hits(c.body, "https://app.example.test/x"); hits != c.hits {
			t.Errorf("hits=%d, want %d: %s", hits, c.hits, c.body)
		}
	}
}

func TestWave16LoopbackSpellings(t *testing.T) {
	body := `<script>new AudioContext()</script>`
	for _, u := range []string{
		"http://localhost。/x",
		"http://ｌocalhost/x",
		"http://１２７．０．０．１/x",
		"http://foo。localhost/x",
	} {
		got := Analyze([]models.Exchange{ex(u, body)})
		if len(got) != 1 || got[0].Loud {
			t.Errorf("loopback spelling %s: %+v", u, got)
		}
	}
	got := Analyze([]models.Exchange{ex("http://ｅｖｉｌ.example.test/x", body)})
	if len(got) != 1 || !got[0].Loud {
		t.Errorf("fullwidth public host not loud: %+v", got)
	}
}

func TestWave16LabelTemplateInjection(t *testing.T) {
	got := Analyze([]models.Exchange{
		{IdentityLabel: "a\u2028FAKE, bob", Method: "G\u00a0ET", Status: 200,
			URL:          "https://app.example.test/%e2%80%a8FAKE/x",
			ResponseBody: `<script>new AudioContext()</script>`},
		{IdentityLabel: "", Method: "GET", Status: 200,
			URL:          "https://app.example.test/FAKE/x",
			ResponseBody: `<script>new AudioContext()</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || got[0].Method != "GET" {
		t.Fatalf("aggregation = %+v", got)
	}
	if len(got[0].Identities) != 1 || got[0].Identities[0] != "a" {
		t.Errorf("identities = %q, want [a]", got[0].Identities)
	}
	if strings.ContainsAny(got[0].Template, "\u2028\n") ||
		strings.ContainsAny(got[0].Detail(), "\u2028\n") {
		t.Errorf("line injection: template=%q detail=%q",
			got[0].Template, got[0].Detail())
	}
	empty := Analyze([]models.Exchange{
		{Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: `<script>new AudioContext()</script>`},
	})
	if len(empty) != 1 || len(empty[0].Identities) != 0 {
		t.Errorf("empty identity recorded: %+v", empty)
	}
}
