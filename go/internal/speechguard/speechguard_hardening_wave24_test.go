package speechguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 24 (extra BM): an alias RHS ending in
// &&, a ternary ?, or a single bitwise |/& replaces
// the API value and stays inert, while || / ?? keep
// it; chained assignment (a = b = SpeechRecognition)
// tracks like usbguard; a destructure assignment from
// window.foo is not from window, and one with a
// nested-object default still tracks.

func wave24Verdicts(body, rawURL string) map[string]int {
	got := Analyze([]models.Exchange{ex(rawURL, body)})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestWave24FalsePositives(t *testing.T) {
	bodies := []string{
		`<script>const SR=SpeechRecognition&&fallback;new SR()</script>`,
		`<script>const SR=SpeechRecognition?fallback:other;new SR()</script>`,
		`<script>const s=speechSynthesis&&fallback;s.speak(u)</script>`,
		`<script>const s=speechSynthesis?fallback:other;s.speak(u)</script>`,
		`<script>const SR=SpeechRecognition|0;new SR()</script>`,
		`<script>const s=speechSynthesis&mask;s.speak(u)</script>`,
		`<script>const s=speechSynthesis;const t=s&&fallback;t.speak(u)</script>`,
		`<script>const SR=SpeechRecognition;const T=SR?fallback:other;new T()</script>`,
		`<script>let SR;({SpeechRecognition:SR}=window.foo);new SR()</script>`,
		`<script>let s;({speechSynthesis:s}=globalThis.foo);s.speak(u)</script>`,
		`<script>const SR=cond?fallback:SpeechRecognition;new SR()</script>`,
	}
	for _, body := range bodies {
		if got := wave24Verdicts(body, "https://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
		if got := wave24Verdicts(body, "http://app.example.test/x"); len(got) != 0 {
			t.Errorf("false positive (http) %q: %v", body, got)
		}
	}
}

func TestWave24TruePositives(t *testing.T) {
	cases := []struct{ body, verdict string }{
		{`<script>const SR=SpeechRecognition||fallback;new SR()</script>`, VerdictRecognition},
		{`<script>const SR=SpeechRecognition??fallback;new SR()</script>`, VerdictRecognition},
		{`<script>const s=speechSynthesis||fallback;s.speak(u)</script>`, VerdictSynthesis},
		{`<script>const s=speechSynthesis;const t=s||fallback;t.speak(u)</script>`, VerdictSynthesis},
		{`<script>let a,b;a=b=SpeechRecognition;new a()</script>`, VerdictRecognition},
		{`<script>let s,t;s=t=speechSynthesis;s.speak(u)</script>`, VerdictSynthesis},
		{`<script>let s;({speechSynthesis:s={}}=window);s.speak(u)</script>`, VerdictSynthesis},
		{`<script>let SR;({SpeechRecognition:SR={}}=window);new SR()</script>`, VerdictRecognition},
	}
	for _, c := range cases {
		got := wave24Verdicts(c.body, "https://app.example.test/x")
		if got[c.verdict] != 1 {
			t.Errorf("missed/double-counted %q: want exactly 1 %s in %v", c.body, c.verdict, got)
		}
	}
}
