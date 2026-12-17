package passwordpolicy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 47 (2026-12-17): noscript content is
// inert when scripting is on, abrupt comment closes do
// not swallow the real form, and non-ASCII bytes before
// the form must not shift the tag scanner.
func TestWave47InertContextsAndScannerOffsets(t *testing.T) {
	for name, body := range map[string]string{
		"noscript": `<noscript><form action="/signup"><input type="password"></form></noscript>`,
		"xmp":      `<xmp><form action="/signup"><input type="password"></form></xmp>`,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/signup", body),
		}); len(entries) != 0 {
			t.Errorf("%s: entries=%+v, want none", name, entries)
		}
	}
	for name, body := range map[string]string{
		"abrupt comment": `<!--><form action="/signup"><input type="password"></form>`,
		"bang comment":   `<!-- note --!><form action="/signup"><input type="password"></form>`,
		"kelvin sign":    "\u212a<form action=\"/signup\"><input type=\"password\"></form>",
		"invalid utf8":   "\xff\xfe<form action=\"/signup\"><input type=\"password\"></form>",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/signup", body),
		})
		if !verdicts(entries)[VerdictNoMinlength].Loud {
			t.Errorf("%s: entries=%+v, want no-minlength loud", name, entries)
		}
	}
}

// Enumerated attribute values are not trimmed by
// browsers: type="password " is a text input. Disabled
// inputs (directly or via fieldset, first legend
// excepted) are not submittable. form= association
// counts both ways.
func TestWave47EnumeratedDisabledAndFormOwnership(t *testing.T) {
	inert := map[string]string{
		"padded type":     `<form action="/signup"><input type="password "></form>`,
		"disabled":        `<form action="/signup"><input type="password" disabled></form>`,
		"fieldset":        `<form action="/signup"><fieldset disabled><input type="password"></fieldset></form>`,
		"form missing":    `<form action="/signup"><input type="password" form="nope"></form>`,
		"hidden by field": `<form action="/signup"><fieldset disabled><legend>cap</legend><input type="password"></fieldset></form>`,
	}
	for name, body := range inert {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/signup", body),
		}); len(entries) != 0 {
			t.Errorf("%s: entries=%+v, want none", name, entries)
		}
	}
	live := map[string]string{
		"legend exception": `<form action="/signup"><fieldset disabled><legend><input type="password"></legend></fieldset></form>`,
		"external form=":   `<form id="su" action="/signup"></form><input type="password" form="su">`,
		"uppercase type":   `<form action="/signup"><input type="PASSWORD"></form>`,
	}
	for name, body := range live {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/signup", body),
		})
		if !verdicts(entries)[VerdictNoMinlength].Loud {
			t.Errorf("%s: entries=%+v, want no-minlength loud", name, entries)
		}
	}
}

// minlength="+12" is a valid HTML non-negative integer;
// an invalid pattern is no constraint at all in browsers.
func TestWave47MinlengthAndPatternValidity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete="new-password" minlength="+12"></form>`),
	})
	if _, ok := verdicts(entries)[VerdictStrongShape]; !ok || len(entries) != 1 {
		t.Fatalf("minlength=+12 entries=%+v, want strong only", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete="new-password" pattern="["></form>`),
	})
	if !verdicts(entries)[VerdictNoMinlength].Loud {
		t.Fatalf("invalid pattern dressed as policy: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete="new-password" pattern=".{12,}"></form>`),
	})
	if _, ok := verdicts(entries)[VerdictStrongShape]; !ok {
		t.Fatalf("valid pattern entries=%+v, want strong", entries)
	}
}

// Identity/method padding aggregates, empty identity is
// not listed, templates carry no control characters and
// percent-encoded hosts still parse.
func TestWave47PaddingTemplateAndPercentHost(t *testing.T) {
	body := `<form action="/signup"><input type="password"></form>`
	mk := func(label, method, raw string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: method,
			URL: raw, Status: 200, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice\nFAKE", " get ", "https://app.example.test/signup"),
		mk("alice\u200b", "GET", "https://app.example.test/signup"),
		mk("", "G\u00a0ET", "https://%61pp.example.test/signup"),
		mk("alice", "GET", "https://app.example.test/sign%0aup"),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "\n") ||
			strings.ContainsAny(e.Template, "\n\r") ||
			strings.ContainsAny(e.Method, " \u00a0") {
			t.Fatalf("injection survived: %+v detail=%q", e, e.Detail())
		}
		for _, id := range e.Identities {
			if id == "" || strings.Contains(id, "FAKE") {
				t.Fatalf("identity not normalised: %+v", e)
			}
		}
	}
	loud := verdicts(entries)[VerdictNoMinlength]
	if loud.Hits < 3 || !reflect.DeepEqual(loud.Identities, []string{"alice"}) {
		t.Fatalf("padding split aggregation: %+v", entries)
	}
}

// A new-password cue in placeholder/aria-label counts;
// current+new pairs judge the new field only; huge and
// malformed bodies stay bounded and deterministic.
func TestWave47FormKindCuesAndDeterminism(t *testing.T) {
	for name, body := range map[string]string{
		"placeholder": `<form action="/account"><input type="password" placeholder="New password"></form>`,
		"aria-label":  `<form action="/account"><input type="password" aria-label="Choose password"></form>`,
		"pair":        `<form action="/account/change-password"><input type="password" autocomplete="current-password"><input type="password" autocomplete="new-password"></form>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/account", body),
		})
		if !verdicts(entries)[VerdictNoMinlength].Loud {
			t.Errorf("%s: entries=%+v, want no-minlength loud", name, entries)
		}
	}
	input := []models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password"></form>`+strings.Repeat("<p>x</p>", 50000)),
		page("https://app.example.test/signup", `<form action="/signup"><input type="password"`),
		page("https://app.example.test/signup", ""),
	}
	first := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reordering changed result:\n%+v\n%+v", got, first)
	}
}
