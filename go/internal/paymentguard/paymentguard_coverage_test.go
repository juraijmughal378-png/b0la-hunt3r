package paymentguard

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covBody = `<script>new PaymentRequest([{supportedMethods: "basic-card"}], ` +
	`{total: {label: "Sample", amount: {currency: "USD", value: "10.00"}}})</script>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"https://shop.example.test/checkout", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "https://shop.example.test/checkout", covBody),
		covExchange("alice", "GET", 201, "https://shop.example.test/checkout", covBody),
		covExchange("alice", "GET", 201, "https://shop.example.test/checkout", covBody),
	})
	e := verdicts(entries)[VerdictBasicCard]
	if e.Hits != 3 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEmptyMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page("https://shop.example.test/checkout", "")},
		"word only":    {page("https://shop.example.test/checkout", `<p>paymentrequest</p>`)},
		"no new":       {page("https://shop.example.test/checkout", `<script>PaymentRequest(methods)</script>`)},
		"relative URL": {page("/checkout", covBody)},
		"hostless URL": {page("checkout", covBody)},
		"bad URL":      {page("https://exa mple.test/checkout", covBody)},
		"control URL":  {page("https://shop.example.test/check\x7fout", covBody)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", body),
	})
	if e := verdicts(entries)[VerdictBasicCard]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSchemeAndLoopbackMatrix(t *testing.T) {
	cases := []struct {
		rawURL string
		loud   bool
	}{
		{"https://shop.example.test/checkout", false},
		{"http://shop.example.test/checkout", true},
		{"http://localhost/checkout", false},
		{"http://shop.localhost/checkout", false},
		{"http://127.0.0.1/checkout", false},
		{"http://[::1]/checkout", false},
		// Wave 58 pin change: 127.0.0.2 was pinned loud,
		// but browsers treat the whole 127/8 range as
		// loopback (a secure context), so the loud
		// verdict was a false positive.
		{"http://127.0.0.2/checkout", false},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page(tc.rawURL, covBody)})
		if len(entries) != 1 || entries[0].Loud != tc.loud {
			t.Fatalf("%s entries = %+v, want loud=%v", tc.rawURL, entries, tc.loud)
		}
	}
	if !isLoopbackHost("LOCALHOST") || isLoopbackHost("example.test") ||
		isLoopbackHost("") {
		t.Fatalf("isLoopbackHost edge mismatch")
	}
}

func TestCoverageClassifyMethodDirect(t *testing.T) {
	pageURL, _ := url.Parse("https://shop.example.test:443/checkout")
	cases := []struct {
		literal string
		verdict string
		ok      bool
	}{
		{"basic-card", VerdictBasicCard, true},
		{" basic-card ", VerdictBasicCard, true},
		{"BASIC-CARD", "", false},
		{"https://pay.example.test/pay", VerdictCrossOriginHandler, true},
		{"https://shop.example.test/pay", VerdictSameOriginHandler, true},
		{"https://SHOP.example.test:443/pay", VerdictSameOriginHandler, true},
		{"http://shop.example.test/pay", VerdictCrossOriginHandler, true},
		{"https://shop.example.test:8443/pay", VerdictCrossOriginHandler, true},
		{"visa", "", false},
		{"/pay", "", false},
		{"https:///no-host", "", false},
		{"javascript:alert(1)", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		verdict, _, ok := classifyMethod(tc.literal, pageURL)
		if verdict != tc.verdict || ok != tc.ok {
			t.Fatalf("classifyMethod(%q) = %s,%v want %s,%v",
				tc.literal, verdict, ok, tc.verdict, tc.ok)
		}
	}
}

func TestCoverageMultipleMethodsDedupedPerCall(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest([`+
				`{supportedMethods: "https://pay.example.test/a"},`+
				`{supportedMethods: "https://other.example.test/b"},`+
				`{supportedMethods: ["basic-card"]}], `+detailsArg+`)</script>`),
	})
	by := verdicts(entries)
	// Two cross-origin handlers in one call: one hit.
	if e := by[VerdictCrossOriginHandler]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if e := by[VerdictBasicCard]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	// Details argument is never scanned for methods: a
	// basic-card string there must not invent a verdict.
	entries = Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest(methodData, {total: {label: "basic-card", `+
				`amount: {currency: "USD", value: "10.00"}}})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictConstruct {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageCapabilityShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>r.canMakePayment(); r.hasEnrolledInstrument()</script>`),
	})
	e := verdicts(entries)[VerdictCapabilityCheck]
	if e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"PaymentRequest:canMakePayment",
		"PaymentRequest:hasEnrolledInstrument"}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
	// On http the capability check is loud too.
	entries = Analyze([]models.Exchange{
		page("http://shop.example.test/checkout",
			`<script>r.canMakePayment()</script>`),
	})
	if len(entries) != 1 || !entries[0].Loud ||
		entries[0].Verdict != VerdictInsecureContext {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageHelpersDirect(t *testing.T) {
	lits := quotedLiterals(`{a: "x", b: 'y', c: ` + "`z`" + `, d: ` + "`${v}`" + `}`)
	if !reflect.DeepEqual(lits, []string{"x", "y", "z"}) {
		t.Fatalf("quotedLiterals = %v", lits)
	}
	if got := callArgs(`[{a: ")"}], details)`, 0); got != `[{a: ")"}], details` {
		t.Fatalf("callArgs = %q", got)
	}
	if got := callArgs(`methods, details`, 0); got != `methods, details` {
		t.Fatalf("unterminated callArgs = %q", got)
	}
	if got := splitTopLevel(""); got != nil {
		t.Fatalf("splitTopLevel empty = %v", got)
	}
	parts := splitTopLevel(`[{a: "x,y"}], {total: 1}`)
	if len(parts) != 2 {
		t.Fatalf("splitTopLevel = %v", parts)
	}
}

func TestCoverageSortLoudFirstMethodVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://shop.example.test/zeta", covBody),
		covExchange("alice", "GET", 200, "http://shop.example.test/alpha", covBody),
		covExchange("alice", "GET", 200, "https://shop.example.test/alpha", covBody),
	})
	if len(entries) != 3 || !entries[0].Loud || entries[1].Loud ||
		entries[2].Loud || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://shop.example.test/checkout", covBody),
		covExchange("bob", "GET", 200, "https://shop.example.test/checkout", covBody),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageRootTemplateAndDetailVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test", covBody),
	})
	if e := verdicts(entries)[VerdictBasicCard]; e.Template != "/" {
		t.Fatalf("entries = %+v", entries)
	}
	base := Entry{Template: "/checkout", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"PaymentRequest:basic-card"}}
	wantSub := map[string]string{
		VerdictInsecureContext:    "plain http",
		VerdictCrossOriginHandler: "cross-origin payment handler",
		VerdictSameOriginHandler:  "same-origin payment handler",
		VerdictBasicCard:          "basic-card payment method",
		VerdictCapabilityCheck:    "probes payment capability",
		VerdictConstruct:          "constructs a PaymentRequest",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /checkout", "3 hit(s)",
			"alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "constructs a PaymentRequest") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                       "/",
		"https://shop.example.test":              "/",
		"https://shop.example.test/":             "/",
		"://bad-url":                             "/",
		"https://shop.example.test/checkout?x=1": "/checkout",
		"https://shop.example.test//checkout//":  "/checkout",
		"https://shop.example.test/checkout;jsessionid=abc":                              "/checkout",
		"https://shop.example.test/;jsessionid=abc/checkout":                             "/checkout",
		"https://shop.example.test/;jsessionid=abc":                                      "/",
		"https://shop.example.test/orders/42/checkout":                                   "/orders/{id}/checkout",
		"https://shop.example.test/orders/550e8400-e29b-41d4-a716-446655440000/checkout": "/orders/{id}/checkout",
		"https://shop.example.test/orders/507f1f77bcf86cd799439011/checkout":             "/orders/{id}/checkout",
		"https://shop.example.test/orders/gggggggggggggggggggggggg/checkout":             "/orders/gggggggggggggggggggggggg/checkout",
		"https://shop.example.test/orders/507f1f77bcf86cd79943901/checkout":              "/orders/{id}/checkout",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
	if isIDShaped("") || isIDShaped("12a") ||
		!isIDShaped("550e8400-e29b-41d4-a716-446655440000") ||
		isIDShaped("550e8400xe29b-41d4-a716-446655440000") {
		t.Fatalf("isIDShaped edge mismatch")
	}
}
