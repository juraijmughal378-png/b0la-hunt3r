package autocompleteguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 21: form autocomplete inheritance is on/off
// only, disabled-fieldset controls are inert (first-legend
// exception aside), expiry hints, unicode label folding.

// A form's autocomplete attribute is an on/off enumerated
// attribute: a field token parked on the form is invalid
// and does not give the input a proper bucket.
func TestWave21FormAutocompleteInheritsOnOffOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a",
			`<form method="post" autocomplete="cc-number"><input name="card_number"></form>`),
		page("https://app.example.test/b",
			`<form method="post" autocomplete="one-time-code"><input name="otp"></form>`),
		page("https://app.example.test/c",
			`<form method="post" autocomplete="off"><input name="ssn"></form>`),
		page("https://app.example.test/d",
			`<form method="post" autocomplete="on"><input name="iban"></form>`),
		// The input's own token still wins over the form's.
		page("https://app.example.test/e",
			`<form method="post" autocomplete="off"><input name="otp" autocomplete="one-time-code"></form>`),
	})
	hits := map[string]int{}
	for _, e := range entries {
		hits[e.Verdict] += e.Hits
	}
	if hits[VerdictGenericAutocomplete] != 3 || hits[VerdictProperAutocomplete] != 2 {
		t.Fatalf("entries = %+v, want 3 generic (form token x2 + form on), 2 proper", entries)
	}
}

// A control inside a disabled fieldset is not submitted or
// autofilled, except inside that fieldset's first legend.
func TestWave21DisabledFieldsetInertLegendCounts(t *testing.T) {
	entries := Analyze([]models.Exchange{page("https://app.example.test/a",
		`<form method="get">`+
			`<fieldset disabled><input name="ssn" autocomplete="off"></fieldset>`+
			`<fieldset disabled><legend><input name="iban" autocomplete="off"></legend>`+
			`<input name="card_number" autocomplete="cc-number"></fieldset>`+
			`<fieldset><input name="otp" autocomplete="one-time-code"></fieldset>`+
			`</form>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveViaGet || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v, want only legend + enabled-fieldset fields loud", entries)
	}
	// A second legend is not exempt, and a nested disabled
	// fieldset disables even inside an exempt legend.
	entries = Analyze([]models.Exchange{page("https://app.example.test/a",
		`<form method="get"><fieldset disabled><legend>pay</legend>`+
			`<legend><input name="ssn" autocomplete="off"></legend></fieldset>`+
			`<fieldset disabled><legend><fieldset disabled>`+
			`<input name="iban" autocomplete="off"></fieldset></legend></fieldset></form>`)})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none", entries)
	}
}

// Card-expiry name hints are payment-card fields even with
// no autocomplete token to declare them; a bare expiry for
// some other thing stays quiet.
func TestWave21CardExpiryHints(t *testing.T) {
	entries := Analyze([]models.Exchange{page("https://app.example.test/a",
		`<form method="post">`+
			`<input name="card_expiry">`+
			`<input name="ccExp" autocomplete="cc-exp">`+
			`<input name="coupon_expiry" autocomplete="off">`+
			`</form>`)})
	by := verdicts(entries)
	if e := by[VerdictGenericAutocomplete]; e.Hits != 1 {
		t.Fatalf("entries = %+v, want card_expiry generic", entries)
	}
	if e := by[VerdictProperAutocomplete]; e.Hits != 1 {
		t.Fatalf("entries = %+v, want ccExp proper only", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("coupon_expiry counted: %+v", entries)
	}
}

// NBSP / format-character padding must not split identity
// aggregation or survive into a rendered detail line.
func TestWave21UnicodeLabelFolding(t *testing.T) {
	mk := func(identity string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: "GET", Status: 200,
			URL:          "https://app.example.test/pay",
			ResponseBody: `<form method="get"><input name="ssn" autocomplete="off"></form>`}
	}
	entries := Analyze([]models.Exchange{
		mk("alice"), mk(" alice "), mk("alice\u200b"), mk("\u202ealice"),
	})
	if len(entries) != 1 || entries[0].Hits != 4 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("entries = %+v, want one entry, identity [alice]", entries)
	}
	d := Entry{Template: "/pa\u202ey", Method: "GE\u200bT",
		Verdict: VerdictSensitiveViaGet, Hits: 1,
		Identities: []string{"bob\u2028FAKE"}, Shapes: []string{"national-id:off\u200b"}}.Detail()
	if strings.ContainsAny(d, "\u202e\u2028\u200b\n") {
		t.Fatalf("detail carries format/line-separator characters: %q", d)
	}
}
