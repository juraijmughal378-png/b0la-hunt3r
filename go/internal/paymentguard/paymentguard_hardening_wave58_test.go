package paymentguard

// Wave 58 hardening (2026-12-17): adversarial probing of
// encoded/obfuscated spellings, benign lookalikes,
// identity/method/template injection, card/secret leakage,
// origin/loopback spellings, determinism and bounded work
// on huge malformed bodies. Local inventory only: every
// shape stays a signal, and no amount, host, card or
// secret value may reach an entry or its Detail line.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave58Verdicts(t *testing.T, body string) map[string]Entry {
	t.Helper()
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", body),
	})
	return verdicts(entries)
}

func wave58AssertNoLeak(t *testing.T, entries []Entry, leaks ...string) {
	t.Helper()
	for _, e := range entries {
		rendered := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, leak := range leaks {
			if strings.Contains(rendered, leak) {
				t.Fatalf("entry leaks %q: %s", leak, rendered)
			}
		}
	}
}

// JS string/identifier escapes, concatenation, bracket and
// optional-call spellings are the same Payment Request
// shapes a browser runs; digit-suffixed, fullwidth and
// zero-width lookalikes are not, and metadata fields such
// as cardCount/hasCard stay quiet.
func TestWave58EncodedSpellingsClassifiedLookalikesQuiet(t *testing.T) {
	classified := []struct {
		name    string
		body    string
		verdict string
	}{
		{"unicode escape method", `<script>new PaymentRequest([{supportedMethods: "basic\u002dcard"}], details)</script>`, VerdictBasicCard},
		{"hex escape method", `<script>new PaymentRequest([{supportedMethods: 'basic\x2dcard'}], details)</script>`, VerdictBasicCard},
		{"code point escape method", `<script>new PaymentRequest([{supportedMethods: "basic\u{2d}card"}], details)</script>`, VerdictBasicCard},
		{"concatenated method", `<script>new PaymentRequest([{supportedMethods: "basic-" + "card"}], details)</script>`, VerdictBasicCard},
		{"triple concatenated method", `<script>new PaymentRequest([{supportedMethods: "basic-" + "ca" + "rd"}], details)</script>`, VerdictBasicCard},
		{"regex literal before method", `<script>new PaymentRequest([{data: {re: /"/}, supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"quoted key", `<script>new PaymentRequest([{"supportedMethods": "basic-card"}], details)</script>`, VerdictBasicCard},
		{"escaped key", `<script>new PaymentRequest([{supported\u004dethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"template literal method", "<script>new PaymentRequest([{supportedMethods: `basic-card`}], details)</script>", VerdictBasicCard},
		{"escaped handler slashes", `<script>new PaymentRequest([{supportedMethods: "https:\u002f\u002fpay.example.test\/pay"}], details)</script>`, VerdictCrossOriginHandler},
		{"backslash handler", `<script>new PaymentRequest([{supportedMethods: "https:\\\\pay.example.test\\pay"}], details)</script>`, VerdictCrossOriginHandler},
		{"tab in handler URL", "<script>new PaymentRequest([{supportedMethods: \"https://pay.exa\tmple.test/pay\"}], details)</script>", VerdictCrossOriginHandler},
		{"escaped constructor", `<script>new Payment\u0052equest([{supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"globalThis constructor", `<script>new globalThis.PaymentRequest([{supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"self constructor", `<script>new self.PaymentRequest([{supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"parenthesised constructor", `<script>new (window.PaymentRequest)([{supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"bracket constructor", `<script>new window["PaymentRequest"]([{supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"comment gap constructor", `<script>new/**/PaymentRequest([{supportedMethods: "basic-card"}], details)</script>`, VerdictBasicCard},
		{"escaped capability", `<script>r.canMake\u0050ayment()</script>`, VerdictCapabilityCheck},
		{"bracket capability", `<script>r["hasEnrolledInstrument"]()</script>`, VerdictCapabilityCheck},
		{"optional capability call", `<script>r.canMakePayment?.()</script>`, VerdictCapabilityCheck},
	}
	for _, tc := range classified {
		by := wave58Verdicts(t, tc.body)
		e, ok := by[tc.verdict]
		if !ok || e.Loud || e.Hits != 1 {
			t.Fatalf("%s: entries = %+v, want one quiet %s", tc.name, by, tc.verdict)
		}
		wave58AssertNoLeak(t, []Entry{e}, "pay.example")
	}

	// Lookalike method identifiers are unknown methods to a
	// browser, so they inventory as an unclassified
	// construct only — never as basic-card.
	for _, literal := range []string{
		"basic-card2", "BASIC-CARD", "basic-\u200bcard",
		"ｂasic-card", "basic_card", "basiccard",
	} {
		by := wave58Verdicts(t,
			`<script>new PaymentRequest([{supportedMethods: "`+literal+`"}], details)</script>`)
		if len(by) != 1 {
			t.Fatalf("literal %q: entries = %+v", literal, by)
		}
		if _, ok := by[VerdictConstruct]; !ok {
			t.Fatalf("literal %q: entries = %+v, want construct only", literal, by)
		}
	}

	// Benign metadata and lookalike names produce nothing.
	quiet := []string{
		`<script>const o = {cardCount: 2, hasCard: true, basicCard: "basic-card"}; o.canMakePaymentCount(); o.hasCard(); o.hasEnrolledInstrumentCount()</script>`,
		`<script>new PaymentRequest2([{supportedMethods: "basic-card"}], details); new PaymentRequests([{supportedMethods: "basic-card"}], details)</script>`,
		"<script>new ＰaymentRequest([{supportedMethods: \"basic-card\"}], details)</script>",
		"<script>new Payment\u200bRequest([{supportedMethods: \"basic-card\"}], details)</script>",
		`<script>const cardCount = 3; if (hasCard) { showCard(); }</script>`,
	}
	for _, body := range quiet {
		if by := wave58Verdicts(t, body); len(by) != 0 {
			t.Fatalf("quiet body %q: entries = %+v", body, by)
		}
	}
}

// Only literals in a top-level supportedMethods value are
// payment methods. Icon/note/data literals, nested
// supportedMethods keys, comments, and everything in the
// details argument (amounts, labels, card or secret
// values) must neither classify nor leak.
func TestWave58NonMethodLiteralsDoNotClassifyOrLeak(t *testing.T) {
	leaks := []string{
		"4111", "sk_live_wave58secret", "pay.example",
		"cdn.example", "999.99", "Wave58 Label",
	}
	constructOnly := []string{
		// Icon URL and a basic-card note beside a dynamic method.
		`<script>new PaymentRequest([{supportedMethods: methodVar, data: {icon: "https://cdn.example.test/i.png", note: "basic-card", cardCount: 2, hasCard: true}}], details)</script>`,
		// supportedMethods nested inside data is not a method.
		`<script>new PaymentRequest([{supportedMethods: methodVar, data: {supportedMethods: "https://pay.example.test/pay"}}], details)</script>`,
		// A comment naming a method is not a method.
		`<script>new PaymentRequest([{supportedMethods: methodVar /* "basic-card" "https://pay.example.test/pay" */}], details)</script>`,
		// A note string quoting the key shape is not a method.
		`<script>new PaymentRequest([{supportedMethods: methodVar, data: {note: "supportedMethods: 'basic-card'"}}], details)</script>`,
	}
	for _, body := range constructOnly {
		entries := Analyze([]models.Exchange{
			page("https://shop.example.test/checkout", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictConstruct {
			t.Fatalf("body %q: entries = %+v, want construct only", body, entries)
		}
		wave58AssertNoLeak(t, entries, leaks...)
	}

	// A real method beside decoy literals yields only the
	// real method's verdict.
	entries := Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest([{supportedMethods: "basic-card", data: {icon: "https://cdn.example.test/i.png", card: "4111-1111-1111-1111", key: "sk_live_wave58secret"}}], `+
				`{total: {label: "Wave58 Label", amount: {currency: "USD", value: "999.99"}}})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBasicCard {
		t.Fatalf("entries = %+v, want basic-card only", entries)
	}
	wave58AssertNoLeak(t, entries, leaks...)

	entries = Analyze([]models.Exchange{
		page("https://shop.example.test/checkout",
			`<script>new PaymentRequest([{supportedMethods: "https://user:sk_live_wave58secret@pay.example.test/pay?token=sk_live_wave58secret", data: {note: "basic-card"}}], details)</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginHandler {
		t.Fatalf("entries = %+v, want cross-origin only", entries)
	}
	wave58AssertNoLeak(t, entries, leaks...)
}

// Padded/control-split identity and method spellings
// aggregate with the plain form, no field can inject a
// Detail line, and grouped card / IBAN path segments fold
// instead of printing the value. A date segment is route
// structure and stays.
func TestWave58IdentityMethodTemplateInjectionAndCardFold(t *testing.T) {
	body := `<script>new PaymentRequest([{supportedMethods: "basic-card"}], details)</script>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice ", Method: " get ", Status: 200,
			URL: "https://shop.example.test/checkout", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://shop.example.test/checkout", ResponseBody: body},
		{IdentityLabel: "al\u200bice", Method: "GE\nT", Status: 200,
			URL: "https://shop.example.test/checkout", ResponseBody: body},
		{IdentityLabel: "alice\t", Method: "g\u200bet", Status: 201,
			URL: "https://shop.example.test/checkout", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 4 ||
		!reflect.DeepEqual(entries[0].Identities, []string{"alice"}) ||
		!reflect.DeepEqual(entries[0].Statuses, []int{200, 201}) {
		t.Fatalf("entries = %+v, want one aggregated GET/alice entry", entries)
	}

	hostile := Analyze([]models.Exchange{
		{IdentityLabel: "alice\nFAKE LINE\r\x1b[31m\u202e", Method: "GET",
			Status: 200, URL: "https://shop.example.test/check%0aFAKE%1b%5b31mout",
			ResponseBody: body},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://shop.example.test/orders/4111-1111-1111-1111/checkout",
			ResponseBody: body},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://shop.example.test/orders/4111.1111.1111.1111/checkout",
			ResponseBody: body},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://shop.example.test/orders/4111%204111%204111%204111/checkout",
			ResponseBody: body},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://shop.example.test/pay/DE89%203704%200044%200532%200130%2000/checkout",
			ResponseBody: body},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://shop.example.test/orders/2026-12-17/checkout",
			ResponseBody: body},
	})
	for _, e := range hostile {
		for _, field := range append([]string{e.Method, e.Template, e.Detail()},
			e.Identities...) {
			if strings.ContainsAny(field, "\n\r\x1b") {
				t.Fatalf("field carries line/escape injection: %q", field)
			}
			for _, r := range field {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					t.Fatalf("field carries control/format rune %U: %q", r, field)
				}
			}
		}
	}
	wave58AssertNoLeak(t, hostile,
		"4111-1111", "4111.1111", "4111 4111", "DE89", "3704 0044")
	foundDate := false
	for _, e := range hostile {
		if e.Template == "/orders/2026-12-17/checkout" {
			foundDate = true
		}
	}
	if !foundDate {
		t.Fatalf("date template lost: %+v", hostile)
	}

	// Detail itself is single-line even for a hand-built
	// hostile entry.
	d := Entry{Method: "GET\nFAKE", Template: "/x\rFAKE\x1b[31m",
		Verdict: VerdictBasicCard, Identities: []string{"a\nFAKE\u202e"},
		Hits: 1, Statuses: []int{200},
		Shapes: []string{"PaymentRequest:basic-card\nFAKE"}}.Detail()
	if strings.ContainsAny(d, "\n\r\x1b\u202e") || !utf8.ValidString(d) {
		t.Fatalf("hostile Detail = %q", d)
	}
}

// Origin comparison follows browser spellings: trailing
// dots, leading-zero default ports and expanded IPv6 are
// the same origin; userinfo tricks, subdomains and scheme
// changes are cross-origin. Loopback secure contexts
// include the whole 127/8 range, trailing-dot localhost
// and expanded ::1 — pin change: 127.0.0.2 was previously
// pinned loud, but browsers treat 127/8 as loopback, so
// the loud verdict there was a false positive. Lookalike
// hosts (localhost.evil.test) stay loud over http.
func TestWave58OriginAndLoopbackSpellings(t *testing.T) {
	same := []struct{ pageURL, handler string }{
		{"https://shop.example.test/checkout", "https://shop.example.test./pay"},
		{"https://shop.example.test./checkout", "https://shop.example.test/pay"},
		{"https://shop.example.test/checkout", "https://shop.example.test:0443/pay"},
		{"http://[::1]/checkout", "http://[0:0:0:0:0:0:0:1]/pay"},
	}
	for _, tc := range same {
		entries := Analyze([]models.Exchange{page(tc.pageURL,
			`<script>new PaymentRequest([{supportedMethods: "`+tc.handler+`"}], details)</script>`)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginHandler ||
			entries[0].Loud {
			t.Fatalf("%s + %s: entries = %+v, want same-origin quiet",
				tc.pageURL, tc.handler, entries)
		}
	}
	cross := []struct{ pageURL, handler string }{
		{"https://shop.example.test/checkout", "https://shop.example.test@pay.example.test/pay"},
		{"https://shop.example.test/checkout", "https://pay.shop.example.test/pay"},
		{"http://localhost/checkout", "https://localhost/pay"},
		{"https://shop.example.test/checkout", "https://shop.example.test:8443/pay"},
	}
	for _, tc := range cross {
		entries := Analyze([]models.Exchange{page(tc.pageURL,
			`<script>new PaymentRequest([{supportedMethods: "`+tc.handler+`"}], details)</script>`)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginHandler ||
			entries[0].Loud {
			t.Fatalf("%s + %s: entries = %+v, want cross-origin quiet",
				tc.pageURL, tc.handler, entries)
		}
		wave58AssertNoLeak(t, entries, "pay.example", "pay.shop")
	}
	for _, rawURL := range []string{
		"http://localhost./checkout",
		"http://shop.localhost./checkout",
		"http://127.0.0.2/checkout",
		"http://127.53.0.9/checkout",
		"http://[0:0:0:0:0:0:0:1]/checkout",
	} {
		entries := Analyze([]models.Exchange{page(rawURL, covBody)})
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict != VerdictBasicCard {
			t.Fatalf("%s: entries = %+v, want quiet basic-card", rawURL, entries)
		}
	}
	for _, rawURL := range []string{
		"http://localhost.evil.test/checkout",
		"http://evil-localhost/checkout",
		"http://127.0.0.1.evil.test/checkout",
		"http://128.0.0.1/checkout",
	} {
		entries := Analyze([]models.Exchange{page(rawURL, covBody)})
		if len(entries) != 1 || !entries[0].Loud ||
			entries[0].Verdict != VerdictInsecureContext {
			t.Fatalf("%s: entries = %+v, want loud insecure context", rawURL, entries)
		}
	}
}

// Reversed input renders identically, status boundaries
// are exact, empty/malformed recordings fabricate nothing,
// and huge malformed bodies (thousands of unterminated
// constructs, deep nesting, capability floods) finish in
// bounded time.
func TestWave58DeterminismBoundariesAndHugeBounded(t *testing.T) {
	basic := `<script>new PaymentRequest([{supportedMethods: "basic-card"}], details)</script>`
	cross := `<script>new PaymentRequest([{supportedMethods: "https://pay.example.test/pay"}], details)</script>`
	forward := []models.Exchange{
		covExchange("bob", "POST", 201, "https://shop.example.test/beta", cross),
		covExchange("alice", "GET", 200, "http://shop.example.test/alpha", basic),
		covExchange("alice", "GET", 200, "https://shop.example.test/alpha", basic),
		covExchange("bob", "GET", 299, "https://shop.example.test/alpha", basic),
	}
	reversed := make([]models.Exchange, len(forward))
	for i, ex := range forward {
		reversed[len(forward)-1-i] = ex
	}
	if a, b := Analyze(forward), Analyze(reversed); !reflect.DeepEqual(a, b) {
		t.Fatalf("reversed input differs:\nforward  %+v\nreversed %+v", a, b)
	}

	var boundary []models.Exchange
	for _, status := range []int{199, 200, 299, 300} {
		boundary = append(boundary, covExchange("alice", "GET", status,
			"https://shop.example.test/checkout", basic))
	}
	entries := Analyze(boundary)
	if len(entries) != 1 || entries[0].Hits != 2 ||
		!reflect.DeepEqual(entries[0].Statuses, []int{200, 299}) {
		t.Fatalf("boundary entries = %+v", entries)
	}

	malformed := []models.Exchange{
		{IdentityLabel: "alice", Method: "", Status: 200,
			URL: "https://shop.example.test/checkout", ResponseBody: basic},
		{IdentityLabel: "alice", Method: "   ", Status: 200,
			URL: "https://shop.example.test/checkout", ResponseBody: basic},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "", ResponseBody: basic},
		{IdentityLabel: "alice", Method: "GET", Status: 0,
			URL: "https://shop.example.test/checkout", ResponseBody: basic},
		page("https://shop.example.test/checkout", "\xff\xfe\x00"),
	}
	if entries := Analyze(malformed); len(entries) != 0 {
		t.Fatalf("malformed entries = %+v", entries)
	}
	// Invalid UTF-8 around a real construct neither panics
	// nor hides it, and the Detail stays valid UTF-8.
	entries = Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", "\xff\xfe"+basic),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictBasicCard ||
		!utf8.ValidString(entries[0].Detail()) {
		t.Fatalf("invalid-utf8 entries = %+v", entries)
	}

	start := time.Now()
	huge := strings.Repeat("new PaymentRequest(", 12000)
	entries = Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", huge),
	})
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("unterminated constructs took %v, want bounded", elapsed)
	}
	if len(entries) != 1 || entries[0].Verdict != VerdictConstruct ||
		entries[0].Hits != 12000 {
		t.Fatalf("huge entries = %+v", entries)
	}

	deep := `<script>new PaymentRequest([{supportedMethods: "basic-card", data: {x: ` +
		strings.Repeat("[", 20000) + strings.Repeat("]", 20000) +
		`}}], details);` + strings.Repeat("r.canMakePayment();", 5000) +
		`</script>`
	start = time.Now()
	entries = Analyze([]models.Exchange{
		page("https://shop.example.test/checkout", deep),
	})
	if elapsed := time.Since(start); elapsed > 4*time.Second {
		t.Fatalf("deep/flood body took %v, want bounded", elapsed)
	}
	by := verdicts(entries)
	if by[VerdictBasicCard].Hits != 1 ||
		by[VerdictCapabilityCheck].Hits != 5000 {
		t.Fatalf("deep entries = %+v", entries)
	}
}
