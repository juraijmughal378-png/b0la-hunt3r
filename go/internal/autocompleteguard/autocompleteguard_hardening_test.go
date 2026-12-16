package autocompleteguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-16 (wave 3): adversarial FP/TP shapes.
// Every behaviour change below was confirmed failing first.

func TestHardeningCommentsAndQuotedLookalikes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Commented-out markup is not served markup.
		page("https://app.example.test/a",
			`<!-- <form method="get"><input name="ssn"></form> -->`+
				`<form method="post"><input name="ssn" autocomplete="off"></form>`),
		// Unterminated comment swallows the rest.
		page("https://app.example.test/b",
			`<p>x</p><!-- <input name="ssn">`),
		// Attribute lookalikes inside a quoted title are inert,
		// and ">" inside a quoted value does not truncate the tag:
		// the real form is POST, the real token is off.
		page("https://app.example.test/c",
			`<form title="method=get >" method="post">`+
				`<input title=" autocomplete=on >" name="ssn" autocomplete="off"></form>`),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictSensitiveViaGet]; ok {
		t.Fatalf("comment/title manufactured GET verdict: %+v", entries)
	}
	proper := 0
	for _, e := range entries {
		if e.Verdict == VerdictProperAutocomplete {
			proper += e.Hits
		}
	}
	if proper != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningEntitiesSolidusAndTokenGrammar(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Browsers entity-decode attribute values and accept a
		// solidus before an attribute name.
		page("https://app.example.test/pay",
			`<form/method="po&#115;t"><input/name="card&#95;number" autocomplete="cc&#45;number"></form>`),
		// Trailing prefix token / "shipping off" are not the
		// autofill grammar: neither is a proper/off shape.
		page("https://app.example.test/pay",
			`<form method="post"><input name="card_number" autocomplete="cc-number shipping">`+
				`<input name="ssn" autocomplete="shipping off"></form>`),
		// NBSP is not ASCII whitespace: it does not separate
		// autofill tokens, so this is one invalid token.
		page("https://app.example.test/pay",
			"<form method=\"post\"><input name=\"card_number\" autocomplete=\"billing\u00a0cc-number\"></form>"),
	})
	by := verdicts(entries)
	if e := by[VerdictProperAutocomplete]; e.Hits != 1 {
		t.Fatalf("entity/solidus proper shape missed: %+v", entries)
	}
	if e := by[VerdictGenericAutocomplete]; e.Hits != 3 {
		t.Fatalf("invalid grammar read as proper/off: %+v", entries)
	}
}

func TestHardeningFormOwnershipShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// Unclosed form: the form element extends to EOF in a
		// browser, so the field is still submitted by GET.
		page("https://app.example.test/a",
			`<form action="/x"><input name="ssn" autocomplete="off">`),
		// Nested form start tags are ignored; the first
		// </form> closes the outer GET form, and a field after
		// the inner close but before the outer close is still
		// in the outer form... in browser parsing the first
		// </form> closes it, so only the first field is GET.
		page("https://app.example.test/b",
			`<form method="get"><form method="post"><input name="ssn" autocomplete="off"></form>`),
		// NBSP-padded method is an invalid enumerated value,
		// which defaults to GET (not POST).
		page("https://app.example.test/c",
			"<form method=\"\u00a0post\u00a0\"><input name=\"ssn\" autocomplete=\"off\"></form>"),
	})
	loud := 0
	for _, e := range entries {
		if e.Verdict == VerdictSensitiveViaGet && e.Loud {
			loud += e.Hits
		}
	}
	if loud != 3 || len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningInertFieldsNameHintsAndHuge(t *testing.T) {
	huge := strings.Repeat("x", 100000)
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<form method="get">`+
				// Disabled fields are not submitted or autofilled.
				`<input name="ssn" disabled>`+
				// Checkbox/button types take no autocomplete.
				`<input type="checkbox" name="otp" autocomplete="off">`+
				`<input type="submit" name="card_number">`+
				// "hotpot" merely contains the letters otp.
				`<input name="hotpot" autocomplete="off">`+
				`</form>`),
		// Huge attribute values: bounded, no leak, still judged.
		page("https://app.example.test/b",
			`<form method="post"><input name="card_number" autocomplete="`+huge+`"></form>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictGenericAutocomplete ||
		entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), huge[:64]) {
		t.Fatalf("detail leaks huge token")
	}
	// Direct helper boundaries.
	if got := hintSegments("cardNumber_x-9"); strings.Join(got, ",") != "card,number,x,9" {
		t.Fatalf("hintSegments = %v", got)
	}
	if fieldToken("on extra") != "invalid" || fieldToken("section-") != "section-" ||
		fieldToken("home tel") != "tel" {
		t.Fatalf("fieldToken boundary mismatch")
	}
	attrs := parseAttrs(`<input disabled name='a' name="b">`)
	if _, ok := attrs["disabled"]; !ok || attrs["name"] != "a" {
		t.Fatalf("parseAttrs = %v", attrs)
	}
}
