package speechguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 21bg (extra): method/constructor/
// setter parameters, catch and for-of/in destructuring
// and bare for-of/in bindings shadow the API names;
// qualifier/Reflect assignment shadows the qualifier;
// Reflect.apply(speechSynthesis.speak, ...) inventories
// like the .call/.apply spellings, alias included.

func wave21bgVerdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave21BGFalsePositives(t *testing.T) {
	bodies := []string{
		`<script>class A{m(SpeechRecognition){return new SpeechRecognition()}}</script>`,
		`<script>class A{constructor(speechSynthesis){speechSynthesis.speak(u)}}</script>`,
		`<script>class A{#m(SpeechRecognition){return new SpeechRecognition()}}</script>`,
		`<script>const o={m(speechSynthesis){speechSynthesis.speak(u)}};</script>`,
		`<script>const o={a:1,m(SpeechRecognition){return new SpeechRecognition()}};</script>`,
		`<script>const o={set x(SpeechRecognition){new SpeechRecognition()}};</script>`,
		`<script>try{}catch({SpeechRecognition}){new SpeechRecognition()}</script>`,
		`<script>try{}catch([speechSynthesis]){speechSynthesis.speak(u)}</script>`,
		`<script>for(SpeechRecognition of xs){new SpeechRecognition()}</script>`,
		`<script>for(speechSynthesis of xs){speechSynthesis.speak(u)}</script>`,
		`<script>for({SpeechRecognition} of xs){new SpeechRecognition()}</script>`,
		`<script>for([speechSynthesis] of xs){speechSynthesis.speak(u)}</script>`,
		`<script>window={speechSynthesis:{speak(){}}};window.speechSynthesis.speak(u)</script>`,
		`<script>for(window of xs){window.speechSynthesis.speak(u)}</script>`,
		`<script>Reflect={construct(){}};Reflect.construct(SpeechRecognition,[])</script>`,
		`<script>let Reflect=fake;Reflect.apply(speechSynthesis.speak,speechSynthesis,[u])</script>`,
	}
	for _, body := range bodies {
		if got := wave21bgVerdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave21bgVerdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave21BGTruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		// Control-flow condition is not a parameter list.
		{`<script>if(SpeechRecognition){new SpeechRecognition()}</script>`, VerdictRecognition},
		// A parameter default referencing the API does
		// not shadow it.
		{`<script>class A{m(x=SpeechRecognition){return new SpeechRecognition()}}</script>`, VerdictRecognition},
		{`<script>class A{m(x){}};new SpeechRecognition()</script>`, VerdictRecognition},
		{`<script>Reflect.apply(speechSynthesis.speak,speechSynthesis,[u])</script>`, VerdictSynthesis},
		{`<script>window.Reflect.apply(window.speechSynthesis.speak,window.speechSynthesis,[u])</script>`, VerdictSynthesis},
		{`<script>const s=speechSynthesis;Reflect.apply(s.speak,s,[u])</script>`, VerdictSynthesis},
		// Destructured alias with an object default.
		{`<script>const {SpeechRecognition:SR={}}=window;new SR()</script>`, VerdictRecognition},
		{`<script>const {speechSynthesis:s={}}=window;s.speak(u)</script>`, VerdictSynthesis},
	}
	for _, c := range cases {
		got := wave21bgVerdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] != 1 {
			t.Errorf("missed/double-counted %q: want exactly 1 %s in %v", c.body, c.verdict, got)
		}
	}
}
