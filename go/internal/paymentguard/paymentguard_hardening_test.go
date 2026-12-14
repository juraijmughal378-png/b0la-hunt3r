package paymentguard

import (
	"fmt"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A set of quiet same-method, same-verdict entries orders
// by template. The homogeneous set forces the comparator
// down the template branch.
func TestHardeningSortByTemplate(t *testing.T) {
	var exchanges []models.Exchange
	for i := 11; i >= 0; i-- {
		exchanges = append(exchanges, page(
			fmt.Sprintf("https://shop.example.test/p%02d", i),
			`<script>new PaymentRequest([{supportedMethods: "basic-card"}], `+
				detailsArg+`)</script>`))
	}
	entries := Analyze(exchanges)
	if len(entries) != 12 {
		t.Fatalf("entries = %+v", entries)
	}
	for i, e := range entries {
		if want := fmt.Sprintf("/p%02d", i); e.Template != want {
			t.Fatalf("entries[%d].Template = %q, want %q (all: %+v)",
				i, e.Template, want, entries)
		}
	}
}

// On a loopback http page (a secure context, so not the
// loud shape) a handler URL with no explicit port is the
// same origin as the page: both default to port 80. An
// explicit :80 matches the implicit default, while a
// different explicit port is a different origin.
func TestHardeningHTTPDefaultPortSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://localhost/checkout",
			`<script>new PaymentRequest([{supportedMethods: "http://localhost/pay"}], `+
				detailsArg+`)</script>`),
		page("http://localhost:80/explicit",
			`<script>new PaymentRequest([{supportedMethods: "http://localhost/pay"}], `+
				detailsArg+`)</script>`),
		page("http://127.0.0.1/other-port",
			`<script>new PaymentRequest([{supportedMethods: "http://127.0.0.1:8080/pay"}], `+
				detailsArg+`)</script>`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	byTemplate := map[string]Entry{}
	for _, e := range entries {
		byTemplate[e.Template] = e
	}
	for _, template := range []string{"/checkout", "/explicit"} {
		if e := byTemplate[template]; e.Verdict != VerdictSameOriginHandler ||
			e.Loud || e.Shapes[0] != "PaymentRequest:same-origin-handler" {
			t.Fatalf("%s entry = %+v", template, e)
		}
	}
	if e := byTemplate["/other-port"]; e.Verdict != VerdictCrossOriginHandler ||
		e.Loud || e.Shapes[0] != "PaymentRequest:cross-origin-handler" {
		t.Fatalf("other-port entry = %+v", e)
	}
}

// Escaped quotes inside string literals in the method-data
// argument must not end the literal early for the call
// scanner: a ")" or "," after an escaped quote is still
// inside the string, so the call is not cut short. An
// escaped backslash before the closing quote leaves the
// quote as the real terminator.
func TestHardeningEscapedQuotesInMethodData(t *testing.T) {
	body := `<script>` +
		`new PaymentRequest([{supportedMethods: "basic-card", data: {note: "a\") , b"}}], ` +
		detailsArg + `);` +
		`new PaymentRequest([{supportedMethods: 'basic-card', data: {note: 'it\'s ) , x'}}], ` +
		detailsArg + `);` +
		`new PaymentRequest([{supportedMethods: "basic-card", data: {note: "a\\"}}], ` +
		detailsArg + `);` +
		`</script>`
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", body),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBasicCard ||
		entries[0].Hits != 3 || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEscapedQuoteBeforeMethodLiteral(t *testing.T) {
	ex := models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:          "https://app.example.test/pay",
		ResponseBody: `<script>new PaymentRequest([{data:{note:'it\'s ) , x'},supportedMethods:'basic-card'}],details)</script>`}
	found := false
	for _, e := range Analyze([]models.Exchange{ex}) {
		if e.Verdict == VerdictBasicCard {
			found = true
		}
	}
	if !found {
		t.Fatalf("basic-card hidden by escaped quote: %+v", Analyze([]models.Exchange{ex}))
	}
}
