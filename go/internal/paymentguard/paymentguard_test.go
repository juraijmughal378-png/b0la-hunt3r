package paymentguard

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

func page(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

const detailsArg = `{total: {label: "Sample order", amount: {currency: "USD", value: "10.00"}}}`

func TestCrossOriginHandlerQuietNoDetailsLeak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest([{supportedMethods: "https://pay.example.test/pay"}], `+
				detailsArg+`)</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginHandler ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	for _, leak := range []string{"pay.example", "10.00", "USD", "Sample order"} {
		if strings.Contains(entries[0].Detail(), leak) {
			t.Fatalf("detail leaks %q: %s", leak, entries[0].Detail())
		}
	}
}

func TestBasicCardQuietInventory(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest([{supportedMethods: "basic-card", `+
				`data: {supportedNetworks: ["visa"]}}], `+detailsArg+`)</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBasicCard ||
		entries[0].Loud ||
		entries[0].Shapes[0] != "PaymentRequest:basic-card" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHTTPPageLoudShapePreserved(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://shop.example.test/checkout",
			`<script>new PaymentRequest([{supportedMethods: "basic-card"}], `+
				detailsArg+`)</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInsecureContext ||
		!entries[0].Loud ||
		entries[0].Shapes[0] != "PaymentRequest:basic-card" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSameOriginHandlerAndCapabilityQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>const r = new PaymentRequest(`+
				`[{supportedMethods: "https://shop.example.test/pay"}], `+
				detailsArg+`); r.canMakePayment()</script>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictSameOriginHandler]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictCapabilityCheck]; !ok || e.Loud ||
		e.Shapes[0] != "PaymentRequest:canMakePayment" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDynamicMethodDataConstructQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest(methodData, `+detailsArg+`)</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictConstruct ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<script>new PaymentRequest([{supportedMethods: "basic-card"}], ` +
		detailsArg + `)</script>`
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://shop.example.test/checkout", ResponseBody: body},
	})
	if e := verdicts(entries)[VerdictBasicCard]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictInsecureContext, VerdictCrossOriginHandler,
		VerdictSameOriginHandler, VerdictBasicCard,
		VerdictConstruct, VerdictCapabilityCheck,
	} {
		e := Entry{Template: "/checkout", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"PaymentRequest:basic-card"}}
		if d := e.Detail(); !strings.Contains(d, "/checkout") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://shop.example.test/orders/42/checkout"); got != "/orders/{id}/checkout" {
		t.Fatalf("templateOf = %q", got)
	}
}
