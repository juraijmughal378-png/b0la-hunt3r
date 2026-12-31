package audioguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane E (2026-12-31): alias / Reflect / string-eval /
// duplicate-key / secret-label adversarial shapes.
func laneEAudio(body string) []Entry {
	return Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/x", ResponseBody: body}})
}

func TestLaneETaggedStringEval(t *testing.T) {
	for _, body := range []string{
		"<script>eval`new AudioContext()`</script>",
		"<script>Function`return new AudioContext()`()</script>",
		"<script>setTimeout`new AudioContext()`</script>",
		"<script>window.eval`new OfflineAudioContext(1,44100,44100)`</script>",
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("tagged string-eval missed: %s -> %+v", body, got)
		}
	}
	// Positive control: plain call spelling already counts.
	if got := laneEAudio(`<script>eval("new AudioContext()")</script>`); len(got) != 1 {
		t.Fatalf("positive control missed: %+v", got)
	}
	for _, body := range []string{
		"<script>const eval = s => s; eval`new AudioContext()`</script>",
		"<script>foo.eval`new AudioContext()`</script>",
		"<script>const Function = s => s; Function`return new AudioContext()`()</script>",
	} {
		if got := laneEAudio(body); len(got) != 0 {
			t.Errorf("shadowed/member tagged callee counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEContainerAliases(t *testing.T) {
	for _, body := range []string{
		`<script>const a=[AudioContext]; new a[0]()</script>`,
		`<script>const a=[0,OfflineAudioContext]; new a[1](1,44100,44100)</script>`,
		`<script>const o={}; Object.assign(o,{AC:AudioContext}); new o.AC()</script>`,
		`<script>new (Object.assign({},{AC:AudioContext}).AC)()</script>`,
		// Duplicate key: last value wins, as in the browser.
		`<script>const o={}; Object.assign(o,{AC:AudioContext,AC:AudioContext}); new o.AC()</script>`,
		`<script>Reflect.construct([AudioContext][0],[])</script>`,
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("container alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const a=[AudioContext]; a[0]=class{}; new a[0]()</script>`,
		`<script>let a=[AudioContext]; a=[class{}]; new a[0]()</script>`,
		`<script>const a=[class{}]; new a[0]()</script>`,
		`<script>const o={}; Object.assign(o,{AC:AudioContext}); o.AC=class{}; new o.AC()</script>`,
		// Duplicate key, fake last: the fake is what runs.
		`<script>const o={}; Object.assign(o,{AC:AudioContext,AC:class{}}); new o.AC()</script>`,
		`<script>const Object={assign:(t,s)=>t}; const o={}; Object.assign(o,{AC:AudioContext}); new o.AC()</script>`,
	} {
		if got := laneEAudio(body); len(got) != 0 {
			t.Errorf("mutated/fake container alias counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneESecretLabels(t *testing.T) {
	for _, label := range []string{
		"pwd=zzzqqq111", "session=zzzqqq111", "cookie=zzzqqq111",
		"otp=zzzqqq111", "password=zzzqqq111",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: label, Method: "GET",
			Status: 200, URL: "https://app.example.test/x",
			ResponseBody: `<script>new AudioContext()</script>`}})
		if len(got) != 1 {
			t.Fatalf("label %q: %+v", label, got)
		}
		joined := strings.Join(got[0].Identities, ",") + got[0].Detail()
		if strings.Contains(joined, "zzzqqq111") {
			t.Errorf("secret label value leaked for %q", label)
		}
	}
	// Positive control: a plain identity still records.
	got := laneEAudio(`<script>new AudioContext()</script>`)
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("plain identity lost: %+v", got)
	}
}

func TestLaneEContainerAliasesWave2(t *testing.T) {
	for _, body := range []string{
		`<script>const o={}; Reflect.set(o,"AC",AudioContext); new o.AC()</script>`,
		`<script>const o={}; Object.defineProperty(o,"AC",{value:AudioContext}); new o.AC()</script>`,
		`<script>const m=new Map([["AC",AudioContext]]); new (m.get("AC"))()</script>`,
		`<script>new ([AudioContext].at(0))()</script>`,
		`<script>new ([0,AudioContext].at(-1))()</script>`,
		`<script>new ([AudioContext].pop())()</script>`,
		`<script>const a=[AudioContext]; new (a.at(0))()</script>`,
		`<script>for(const AC of [AudioContext]) new AC()</script>`,
		`<script>const o={...{AC:AudioContext}}; new o.AC()</script>`,
		`<script>const a=[...[AudioContext]]; new a[0]()</script>`,
		`<script>const a=Array.from([AudioContext]); new a[0]()</script>`,
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("wave2 container alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const o={}; Reflect.set(o,"AC",AudioContext); o.AC=class{}; new o.AC()</script>`,
		`<script>const Reflect={set:(o,k,v)=>o}; const o={}; Reflect.set(o,"AC",AudioContext); new o.AC()</script>`,
		`<script>const m=new Map([["AC",AudioContext]]); m.set("AC",class{}); new (m.get("AC"))()</script>`,
		`<script>const o={...{AC:class{}}}; new o.AC()</script>`,
		`<script>for(const AC of [class{}]) new AC()</script>`,
	} {
		if got := laneEAudio(body); len(got) != 0 {
			t.Errorf("wave2 fake/mutated alias counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEContainerAliasesWave3(t *testing.T) {
	for _, body := range []string{
		`<script>for(const AC of [class{},AudioContext]) new AC()</script>`,
		`<script>try{throw AudioContext}catch(AC){new AC()}</script>`,
		`<script>for(const [k,AC] of Object.entries({x:AudioContext})) new AC()</script>`,
		`<script>for(const AC of Object.values({x:AudioContext})) new AC()</script>`,
		`<script>const o={AC:AudioContext}; new (Reflect.get(o,"AC"))()</script>`,
		`<script>const o={AC:AudioContext}; new o.AC()</script>`,
		`<script>const o=Object.freeze({AC:AudioContext}); new o.AC()</script>`,
		`<script>const o={}; Object.assign(o,{x:1},{AC:AudioContext}); new o.AC()</script>`,
		`<script>new (Object.assign({},{x:1},{AC:AudioContext}).AC)()</script>`,
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("wave3 container alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>try{throw class{}}catch(AC){new AC()}</script>`,
		`<script>const o={AC:AudioContext}; o.AC=class{}; new o.AC()</script>`,
		`<script>const o={}; Object.assign(o,{AC:AudioContext},{AC:class{}}); new o.AC()</script>`,
		`<script>const AudioContext=class{}; eval("new AudioContext()")</script>`,
	} {
		if got := laneEAudio(body); len(got) != 0 {
			t.Errorf("wave3 fake/mutated alias counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEContainerAliasesWave4(t *testing.T) {
	for _, body := range []string{
		`<script>const o={}; Object.assign(o,{AC:class{}}); Object.assign(o,{AC:AudioContext}); new o.AC()</script>`,
		`<script>const s=new Set([AudioContext]); new ([...s][0])()</script>`,
		`<script>const s=new Set([AudioContext]); for(const AC of s) new AC()</script>`,
		`<script>Promise.resolve(AudioContext).then(AC=>new AC())</script>`,
		`<script>async function f(){const AC=await Promise.resolve(AudioContext); new AC()}</script>`,
		`<script>const o=Object.fromEntries([["AC",AudioContext]]); new o.AC()</script>`,
		`<script>const a=[class{},AudioContext]; new a[1]()</script>`,
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("wave4 container alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		// Sequential assign, fake last: the fake runs.
		`<script>const o={}; Object.assign(o,{AC:AudioContext}); Object.assign(o,{AC:class{}}); new o.AC()</script>`,
		`<script>const s=new Set([class{}]); for(const AC of s) new AC()</script>`,
		`<script>Promise.resolve(class{}).then(AC=>new AC())</script>`,
	} {
		if got := laneEAudio(body); len(got) != 0 {
			t.Errorf("wave4 fake alias counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEWeakRefAlias(t *testing.T) {
	if got := laneEAudio(`<script>const r=new WeakRef(AudioContext); new (r.deref())()</script>`); len(got) != 1 {
		t.Errorf("WeakRef alias missed: %+v", got)
	}
	if got := laneEAudio(`<script>const r=new WeakRef(class{}); new (r.deref())()</script>`); len(got) != 0 {
		t.Errorf("WeakRef fake counted: %+v", got)
	}
}

func TestLaneEGeneratorAndFunctionParam(t *testing.T) {
	for _, body := range []string{
		`<script>function* g(){yield AudioContext} new (g().next().value)()</script>`,
		`<script>Function("AC","return new AC()")(AudioContext)</script>`,
		`<script>new Function("AC","return new AC()")(AudioContext)</script>`,
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("generator/function-param missed: %s -> %+v", body, got)
		}
	}
	if got := laneEAudio(`<script>Function("AC","return new AC()")(class{})</script>`); len(got) != 0 {
		t.Errorf("function-param fake counted: %+v", got)
	}
}

func TestLaneEContainerAliasesWave7(t *testing.T) {
	for _, body := range []string{
		`<script>const m=new Map([["AC",class{}],["AC",AudioContext]]); new (m.get("AC"))()</script>`,
		`<script>Promise.resolve(AudioContext).then(function(AC){new AC()})</script>`,
		`<script>const o={}; Reflect.set(o,"A"+"C",AudioContext); new o.AC()</script>`,
		`<script>const s=new Set([AudioContext]); new (s.values().next().value)()</script>`,
	} {
		if got := laneEAudio(body); len(got) != 1 {
			t.Errorf("wave7 alias missed: %s -> %+v", body, got)
		}
	}
	if got := laneEAudio(`<script>const m=new Map([["AC",AudioContext],["AC",class{}]]); new (m.get("AC"))()</script>`); len(got) != 0 {
		t.Errorf("map duplicate fake-last counted: %+v", got)
	}
}

// A brace-heavy generated body must not make container
// normalisation quadratic (shadow scans are cached,
// opaque containers skipped).
func TestLaneEBraceHeavyBody(t *testing.T) {
	body := "<script>"
	for i := 0; i < 400; i++ {
		body += "const o={a:{b:{c:1}}};Object.assign(o,{x:{y:{z:2}}});"
	}
	body += "new AudioContext()</script>"
	if got := laneEAudio(body); len(got) != 1 {
		t.Fatalf("brace-heavy body: %+v", got)
	}
}
