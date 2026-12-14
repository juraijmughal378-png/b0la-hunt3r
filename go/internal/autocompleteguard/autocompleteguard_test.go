package autocompleteguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestSensitiveViaGetLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="get" action="/pay"><input name="card_number" autocomplete="cc-number"></form>`),
		// Missing method is GET by HTML default; proper
		// shape is suppressed beside the loud verdict.
		page("https://app.example.test/pay",
			`<form action="/verify"><input name="ssn" autocomplete="off"></form>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictSensitiveViaGet]
	if !ok || !e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if _, ok := by[VerdictProperAutocomplete]; ok {
		t.Fatalf("proper shape not suppressed: %+v", entries)
	}
}

func TestGenericAutocompleteQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="post" action="/pay">`+
				`<input name="card_number" autocomplete="on">`+
				`<input name="cvv" autocomplete="name">`+
				`<input name="iban">`+
				`</form>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictGenericAutocomplete]
	if !ok || e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "bank:missing,payment-card:generic,payment-card:on"
	if strings.Join(e.Shapes, ",") != want {
		t.Fatalf("shapes = %v, want %s", e.Shapes, want)
	}
}

func TestProperAutocompleteQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="post" action="/pay">`+
				`<input name="card_number" autocomplete="cc-number">`+
				`<input name="ssn" autocomplete="off">`+
				`<input name="otp" autocomplete="one-time-code">`+
				`</form>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictProperAutocomplete ||
		entries[0].Loud || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestOneTimeCodeMisuse(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="post" action="/pay">`+
				`<input name="card_number" autocomplete="one-time-code">`+
				`<input name="otp" autocomplete="off">`+
				`<input type="password" name="p" autocomplete="one-time-code">`+
				`</form>`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictOneTimeCodeMisuse]
	if !ok || e.Loud || e.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonSensitiveAndPasswordIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<form method="get" action="/login">`+
				`<input name="email" autocomplete="email">`+
				`<input type="password" name="p" autocomplete="current-password">`+
				`<input name="zip_code" autocomplete="postal-code">`+
				`</form>`),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNoLeakOfNamesOrTokens(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="post" action="/pay">`+
				`<input name="card_number_secretfield" autocomplete="planted-token-value">`+
				`</form>`),
	})
	for _, e := range entries {
		if strings.Contains(e.Detail(), "secretfield") ||
			strings.Contains(e.Detail(), "planted-token") {
			t.Fatalf("detail leaks: %s", e.Detail())
		}
	}
	if e := verdicts(entries)[VerdictGenericAutocomplete]; e.Hits != 1 ||
		len(e.Shapes) != 1 || e.Shapes[0] != "payment-card:other" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/pay",
			`<form method="get" action="/pay"><input name="ssn"></form>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/pay",
			ResponseBody: `<form method="get" action="/pay"><input name="ssn"></form>`},
	})
	by := verdicts(entries)
	if e := by[VerdictSensitiveViaGet]; e.Hits != 2 || len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictSensitiveViaGet, VerdictGenericAutocomplete,
		VerdictOneTimeCodeMisuse, VerdictProperAutocomplete,
	} {
		e := Entry{Template: "/pay", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"national-id:missing:get-form"}}
		if d := e.Detail(); !strings.Contains(d, "/pay") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/pay"); got != "/users/{id}/pay" {
		t.Fatalf("templateOf = %q", got)
	}
}
