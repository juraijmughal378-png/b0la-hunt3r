package methodmix

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 28 (2026-12-17).

// Same host, different scheme or port is a different surface:
// an https HEAD success must not pair with an http GET refusal
// to fabricate verb asymmetry. Explicit default ports and a
// trailing dot are the same surface and do pair.
func TestWave28CrossSchemePortNotMerged(t *testing.T) {
	for _, pair := range [][2]string{
		{"http://lab.example.test/api/docs/9", "https://lab.example.test/api/docs/9"},
		{"http://lab.example.test/api/docs/9", "http://lab.example.test:8080/api/docs/9"},
		{"https://lab.example.test/api/docs/9", "https://lab.example.test:8443/api/docs/9"},
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", pair[0], 401),
			ex("HEAD", pair[1], 200),
		})
		for _, e := range entries {
			if e.Verdict == VerdictAsymmetry {
				t.Errorf("%s + %s fabricated asymmetry: %+v", pair[0], pair[1], entries)
			}
		}
	}
	for _, pair := range [][2]string{
		{"http://lab.example.test/api/docs/9", "http://lab.example.test:80/api/docs/9"},
		{"https://lab.example.test./api/docs/9", "https://LAB.example.test:0443/api/docs/9"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("GET", pair[0], 401),
			ex("HEAD", pair[1], 200),
		}))
		if e.Verdict != VerdictAsymmetry {
			t.Errorf("%s + %s verdict = %s, want asymmetry", pair[0], pair[1], e.Verdict)
		}
	}
}

// Two hosts can yield indistinguishable template+verdict
// entries; their relative order must still be deterministic
// across runs (map iteration must not leak into output).
func TestWave28DeterministicOrderAcrossHosts(t *testing.T) {
	exchanges := []models.Exchange{
		ex("HEAD", "http://a.example.test/api/docs/9", 200),
		ex("OPTIONS", "http://b.example.test/api/docs/9", 200),
		ex("TRACE", "http://c.example.test/api/docs/9", 200),
		ex("HEAD", "http://d.example.test/api/docs/9", 403),
	}
	first := Analyze(exchanges)
	if len(first) != 4 {
		t.Fatalf("entries = %+v", first)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d order differs:\n%+v\nvs\n%+v", i, got, first)
		}
	}
}

// A recorded "method" carrying non-token characters or an
// absurd length is not an HTTP method; printing it verbatim
// in Detail would leak whatever was stuffed into the field.
func TestWave28MalformedMethodNotPrinted(t *testing.T) {
	for _, method := range []string{
		"HEAD/FAKESECRET28",
		"HEAD:FAKESECRET28",
		"HEAD\x00FAKESECRET28",
		strings.Repeat("X", 5000),
		"ＨＥＡＤ",
	} {
		entries := Analyze([]models.Exchange{
			ex("GET", "http://lab/api/docs/9", 401),
			ex(method, "http://lab/api/docs/9", 200),
		})
		for _, e := range entries {
			if strings.Contains(e.Detail(), "FAKESECRET28") ||
				len(e.Detail()) > 1000 {
				t.Errorf("method %q leaked into detail: %q", method, e.Detail())
			}
			if e.Verdict == VerdictAsymmetry {
				t.Errorf("malformed method %q fabricated asymmetry", method)
			}
		}
	}
	// A real custom verb within token rules still counts.
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/docs/9", 403),
		ex("PROPFIND", "http://lab/api/docs/9", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("PROPFIND verdict = %s", e.Verdict)
	}
}

// Encoded ID segments fold like their decoded forms, and
// query/fragment/userinfo secrets never reach the template.
func TestWave28EncodedIDsAndURLSecretsNotLeaked(t *testing.T) {
	for _, rawURL := range []string{
		"http://lab/api/docs/cust%5f42",
		"http://lab/api/docs/%34%32",
		"http://user:FAKESECRET28@lab/api/docs/9?token=FAKESECRET28#FAKESECRET28",
	} {
		e := only(t, Analyze([]models.Exchange{ex("HEAD", rawURL, 200)}))
		if strings.Contains(e.Template, "FAKESECRET28") ||
			strings.Contains(e.Template, "cust") || strings.Contains(e.Template, "42") {
			t.Errorf("url %s template leaks: %q", rawURL, e.Template)
		}
		if !strings.HasSuffix(e.Template, "{id}") {
			t.Errorf("url %s template = %q, want folded {id}", rawURL, e.Template)
		}
	}
}

// Status boundaries, input immutability and repeat stability
// over a larger mixed recording.
func TestWave28BoundariesAndInputUnmutated(t *testing.T) {
	var exchanges []models.Exchange
	for i := 0; i < 200; i++ {
		exchanges = append(exchanges,
			ex("get", "http://lab/api/docs/9", 403),
			ex("head", "http://lab/api/docs/9", 204),
			ex("OPTIONS", "http://lab/api/docs/9", 299),
			ex("TRACE", "http://lab/api/docs/9", 300),
		)
	}
	before := append([]models.Exchange(nil), exchanges...)
	first := Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatal("Analyze mutated its input")
	}
	e := only(t, first)
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s (%+v)", e.Verdict, e.Methods)
	}
	byMethod := map[string]MethodStat{}
	for _, m := range e.Methods {
		byMethod[m.Method] = m
	}
	if byMethod["HEAD"].Successes != 200 || byMethod["OPTIONS"].Successes != 200 ||
		byMethod["TRACE"].Successes != 0 || byMethod["GET"].Refusals != 200 {
		t.Fatalf("stats = %+v", e.Methods)
	}
	for i := 0; i < 10; i++ {
		if got := Analyze(exchanges); !reflect.DeepEqual(got, first) {
			t.Fatal("repeated Analyze differs")
		}
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil input = %+v", got)
	}
}
