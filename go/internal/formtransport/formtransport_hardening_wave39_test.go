package formtransport

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 39: only real form elements judge (raw
// text/template/quoted shapes inert), form-owner and base
// resolution follow the browser, enumerated values are not
// trimmed, CSRF tokens are not secrets, and identity/method
// padding cannot split aggregation or inject detail lines.

func TestWave39NonExecutableFormsQuiet(t *testing.T) {
	form := `<form method="get" action="http://evil.example.test/"><input type="password"></form>`
	for name, body := range map[string]string{
		"script string": `<script>var s = '` + form + `';</script>`,
		"textarea":      `<textarea>` + form + `</textarea>`,
		"title":         `<title>` + form + `</title>`,
		"template":      `<template>` + form + `</template>`,
		"quoted attr":   `<div title="` + form + `">x</div>`,
		"plaintext":     `<plaintext>` + form,
	} {
		if entries := Analyze([]models.Exchange{
			page("https://app.example.test/login", body),
		}); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", name, entries)
		}
	}
	// A real form after inert content still judges.
	entries := Analyze([]models.Exchange{page("https://app.example.test/login",
		`<template>`+form+`</template>`+
			`<form method="post" action="/login"><input type="password"></form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPSPost {
		t.Fatalf("after-template entries = %+v", entries)
	}
}

func TestWave39FormOwnerBaseAndCanonical(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Password field owned via form= from outside the form.
		page("https://app.example.test/login",
			`<form id="f" method="get" action="/login"></form>`+
				`<input form="f" type="password">`),
		// Field reassociated away to a missing form: not
		// submitted with this GET form.
		page("https://app.example.test/other",
			`<form method="get" action="/other">`+
				`<input form="missing" type="password"></form>`),
		// Disabled fieldset: field not submitted.
		page("https://app.example.test/fieldset",
			`<form method="get" action="/fieldset"><fieldset disabled>`+
				`<input type="password"></fieldset></form>`),
		// Base href retargets a relative action cross-origin.
		page("https://app.example.test/base",
			`<base href="https://pay.example.test/">`+
				`<form method="post" action="/charge"><input type="password"></form>`),
		// Trailing-dot spelling of the page host is same-origin.
		page("https://app.example.test/dot",
			`<form method="post" action="https://app.example.test./login">`+
				`<input type="password"></form>`),
		// Cross-scheme opaque action is an authority.
		page("http://app.example.test/opaque",
			`<form method="post" action="https:pay.example.test/charge">`+
				`<input type="password"></form>`),
	})
	hits := map[string]int{}
	for _, e := range entries {
		hits[e.Verdict] += e.Hits
	}
	if hits[VerdictSensitiveViaGET] != 1 {
		t.Fatalf("form-owner GET entries = %+v", entries)
	}
	if hits[VerdictCrossOriginSensitive] != 2 {
		t.Fatalf("base/opaque cross-origin entries = %+v", entries)
	}
	if hits[VerdictHTTPSPost] != 1 {
		t.Fatalf("trailing-dot entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "pay.example") {
			t.Fatalf("detail leaks action host: %s", e.Detail())
		}
	}
}

func TestWave39EnumeratedValuesNotTrimmed(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// " post " is an invalid enumerated value: GET.
		page("https://app.example.test/a",
			`<form method=" post " action="/a"><input type="password"></form>`),
		// " password " is an invalid type: a text field.
		page("https://app.example.test/b",
			`<form method="get" action="/b"><input type=" password " name="q"></form>`),
		// Invalid button type defaults to submit, so its
		// formaction override is real.
		page("https://app.example.test/c",
			`<form method="post" action="/c"><input type="password">`+
				`<button type=" banana " formaction="http://evil.example.test/x">go</button></form>`),
		// Invalid input type is text, never a submit override.
		page("https://app.example.test/d",
			`<form method="post" action="/d"><input type="password">`+
				`<input type=" banana " formaction="http://evil.example.test/y"></form>`),
	})
	hits := map[string]int{}
	for _, e := range entries {
		hits[e.Verdict] += e.Hits
	}
	if hits[VerdictSensitiveViaGET] != 1 {
		t.Fatalf("padded method entries = %+v", entries)
	}
	if hits[VerdictSensitiveOverHTTP] != 1 {
		t.Fatalf("button override entries = %+v", entries)
	}
	if hits[VerdictHTTPSPost] != 2 {
		t.Fatalf("https post entries = %+v", entries)
	}
}

func TestWave39FieldClassShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// CSRF token hidden field in a search form is not a
		// secret-bearing GET form.
		page("https://app.example.test/search",
			`<form method="get" action="/search"><input name="q">`+
				`<input type="hidden" name="csrf_token" value="SECRET">`+
				`<input type="hidden" name="authenticity_token" value="SECRET"></form>`),
		// autocomplete declares a password field even when
		// type=text.
		page("https://app.example.test/login",
			`<form method="get" action="/login">`+
				`<input type="text" name="field1" autocomplete="current-password"></form>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveViaGET ||
		!entries[0].Loud || strings.Contains(entries[0].Detail(), "SECRET") {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestWave39IdentityMethodPaddingAndHuge(t *testing.T) {
	body := `<form method="post" action="/login"><input type="password"></form>`
	mk := func(id, method string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: "https://app.example.test/login", ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE", "G\x00ET"), mk("alice", "GET"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("entries = %+v", entries)
	}
	again := Analyze([]models.Exchange{
		mk("alice", "GET"), mk(" alice ", " get "), mk("alice\nFAKE", "G\x00ET"),
	})
	if !reflect.DeepEqual(entries, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
	for _, b := range []string{"", "<form", "\x00\xff<form method=get>",
		strings.Repeat("<form ", 40000)} {
		_ = Analyze([]models.Exchange{page("https://app.example.test/x", b)})
	}
}
