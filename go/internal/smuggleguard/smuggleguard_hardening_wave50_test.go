package smuggleguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 50 hardening: combo/control obfuscations, lookalike
// quietness, identity/method/template injection, value
// non-leakage, determinism under reordering.

// Combo obfuscations must not slip past by stacking two
// known tricks: padding around an underscore/x-/spaced/
// colon variant, DEL and unicode-format padding, internal
// whitespace where the hyphen belongs, a colon-glued value
// recorded inside the name, and obs-fold tails. Every one
// of these names is an invalid header name, so flagging it
// loud cannot false-positive a benign valid header.
func TestWave50ComboAndControlPaddedVariantsLoud(t *testing.T) {
	teNames := []string{
		" transfer_encoding",
		"transfer_encoding\t",
		"\tx-transfer-encoding ",
		" transfer encoding",
		"transfer-encoding: ",
		" transfer-encoding:",
		"transfer-encoding::",
		"transfer-encoding:chunked",
		"transfer-encoding\x7f",
		"\x7ftransfer-encoding",
		"\u200btransfer-encoding",
		"transfer-encoding\ufeff",
		"\u3000transfer-encoding",
		"transfer-encoding\u2003",
		"transfer\tencoding",
		"transfer\x0bencoding",
		"transfer -encoding",
		"transfer- encoding",
		"x-fold\r\n transfer-encoding",
		"x-fold\r\ntransfer-encoding: chunked",
	}
	for _, name := range teNames {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		e, ok := verdicts(entries)[VerdictTEObfuscatedName]
		if !ok || !e.Loud {
			t.Errorf("TE name %q entries = %+v, want loud obfuscated-TE", name, entries)
			continue
		}
		// Labels are fixed strings: the raw recorded name
		// (controls, folded tail, glued value) never echoes.
		for _, h := range e.Headers {
			if strings.ContainsAny(h, "\r\n\x00\x7f") || strings.Contains(h, "chunked") {
				t.Errorf("TE name %q header label %q echoes raw name", name, h)
			}
		}
		if d := e.Detail(); strings.ContainsAny(d, "\r\n\x00\x7f\x1b") {
			t.Errorf("TE name %q detail injects controls: %q", name, d)
		}
	}

	clNames := []string{
		" content_length",
		"\tx-content-length\t",
		"content\tlength",
		"content-length\x7f",
		" content-length:5",
	}
	for _, name := range clNames {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr(name, "transfer-encoding"), hdr()),
		})
		e, ok := verdicts(entries)[VerdictCLObfuscatedName]
		if !ok || !e.Loud {
			t.Errorf("CL name %q entries = %+v, want loud obfuscated-CL", name, entries)
		}
		if d := e.Detail(); strings.Contains(d, ":5") {
			t.Errorf("CL name %q detail leaks glued value: %q", name, d)
		}
	}

	// Response side: canonical TE beside a combo-padded
	// obfuscated CL is ambiguous response framing, loud.
	entries := Analyze([]models.Exchange{
		exchange(200, hdr(), hdr("transfer-encoding", " content_length ")),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictResponseCLTE]; !ok {
		t.Errorf("response combo entries = %+v, want response CL+TE", entries)
	}
	if _, ok := by[VerdictCLObfuscatedName]; !ok {
		t.Errorf("response combo entries = %+v, want obfuscated-CL", entries)
	}

	// Refused combo probes stay quiet: rejection is good.
	entries = Analyze([]models.Exchange{
		exchange(400, hdr(" transfer_encoding"), hdr()),
	})
	if len(entries) != 0 {
		t.Fatalf("refused combo entries = %+v, want none", entries)
	}
}

// Lookalikes that are valid distinct header names (or
// unicode homoglyphs no HTTP parser folds to ASCII) must
// stay quiet, and recorded values / bodies are never
// judged or echoed: CL/TE values are not in the recorder
// allowlist, so a value riding a foreign export is
// unjudgeable shape, not evidence — and never output.
func TestWave50LookalikesQuietAndValuesNeverEchoed(t *testing.T) {
	teLookalikes := []string{
		"transfer.encoding",
		"transferencoding",
		"transfer-encoding-",
		"x-transfer-encoding-foo",
		"my-transfer-encoding",
		"ｔransfer-encoding", // fullwidth t
		"transfer－encoding", // fullwidth hyphen
		"transfer-encоding", // Cyrillic o
		"te",
		"trailer",
		"",
		"   ",
		"\x00",
	}
	for _, name := range teLookalikes {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		if len(entries) != 0 {
			t.Errorf("TE lookalike %q entries = %+v, want none", name, entries)
		}
	}
	clLookalikes := []string{
		"content.length",
		"contentlength",
		"content-lengths",
		"x-content-length-foo",
		"ｃontent-length", // fullwidth c
	}
	for _, name := range clLookalikes {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr(name, "transfer-encoding"), hdr()),
		})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("CL lookalike %q loud entry = %+v, want quiet only", name, e)
			}
		}
	}

	// Obfuscated TE *values* and chunk extensions live in
	// data the recorder never captures; a foreign value
	// must neither create a verdict nor leak into output.
	const secret = "SECRET-VALUE-9f27"
	ex := exchange(200, []models.HeaderRecord{
		{Name: "transfer-encoding", Present: true, Value: " chunked; ext=" + secret},
		{Name: "x-custom", Present: true, Value: secret},
	}, hdr())
	ex.RequestBody = "5; ext=" + secret + "\r\nhello\r\n0\r\n\r\n"
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictChunkedRequest {
		t.Fatalf("value-shape entries = %+v, want chunked only", entries)
	}
	if strings.Contains(entries[0].Detail(), secret) {
		t.Fatalf("detail leaks recorded value: %q", entries[0].Detail())
	}

	ex = exchange(200, []models.HeaderRecord{
		{Name: "content-length", Present: true, Value: secret},
		{Name: "transfer-encoding", Present: true, Value: secret},
	}, hdr())
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictCLTEBothServed {
		t.Fatalf("CL+TE value entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), secret) ||
		strings.Contains(strings.Join(entries[0].Headers, ","), secret) {
		t.Fatalf("output leaks recorded value: %+v", entries[0])
	}
}

// Identity and method padding aggregates into one group;
// control/format characters in either cannot split the
// group or inject lines into Detail. Empty identities
// list nothing rather than a blank pseudo-identity.
func TestWave50IdentityMethodPaddingAggregatesNoInjection(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	variants := []struct{ method, identity string }{
		{" post ", " alice "},
		{"POST", "alice"},
		{"PO ST", "\talice\r\n"},
		{"post\x00", "alice\x00"},
		{"post\n", "alice\u200b"},
		{"\u200bpost\ufeff", "\u3000alice\u2003"},
		{"Post", ""},
		{"POST", "   "},
	}
	var exchanges []models.Exchange
	for _, v := range variants {
		ex := exchange(200, both, hdr())
		ex.Method, ex.IdentityLabel = v.method, v.identity
		exchanges = append(exchanges, ex)
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 {
		t.Fatalf("padded variants split into %+v, want one entry", entries)
	}
	e := entries[0]
	if e.Method != "POST" || e.Hits != len(variants) {
		t.Fatalf("entry = %+v, want POST x%d", e, len(variants))
	}
	if len(e.Identities) != 1 || e.Identities[0] != "alice" {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
	if d := e.Detail(); strings.ContainsAny(d, "\r\n\x00\x7f\x1b") {
		t.Fatalf("detail injects controls: %q", d)
	}

	// A hostile label/method renders as one inert line.
	ex := exchange(200, both, hdr())
	ex.Method = "POST\r\nFAKE: loud"
	ex.IdentityLabel = "alice\nFAKE-LINE\x1b[31m"
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 {
		t.Fatalf("hostile entries = %+v", entries)
	}
	if d := entries[0].Detail(); strings.ContainsAny(d, "\r\n\x1b") {
		t.Fatalf("hostile detail injects: %q", d)
	}
	for _, id := range entries[0].Identities {
		if strings.ContainsAny(id, "\r\n\x1b") {
			t.Fatalf("identity injects: %q", id)
		}
	}
}

// The template must not carry secrets or inject Detail
// lines: userinfo, query, fragment, matrix parameters,
// token/email path segments and percent-encoded controls
// all fold away, and padded spellings of one route group.
func TestWave50TemplateInjectionAndSecretLeak(t *testing.T) {
	const secret = "SECRET-TOKEN-51ab"
	both := hdr("content-length", "transfer-encoding")
	urls := []string{
		"https://user:" + secret + "@app.example.test/submit?token=" + secret + "#" + secret,
		"https://app.example.test/submit;jsessionid=" + secret,
		"https://app.example.test/submit%20",
		"https://app.example.test/%20submit",
	}
	var exchanges []models.Exchange
	for _, u := range urls {
		ex := exchange(200, both, hdr())
		ex.URL = u
		exchanges = append(exchanges, ex)
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Template != "/submit" ||
		entries[0].Hits != len(urls) {
		t.Fatalf("template aggregation = %+v, want one /submit x%d", entries, len(urls))
	}
	if strings.Contains(entries[0].Detail(), secret) {
		t.Fatalf("detail leaks secret: %q", entries[0].Detail())
	}

	for raw, want := range map[string]string{
		"https://app.example.test/submit%0aFAKE-LINE":        "/submitFAKE-LINE",
		"https://app.example.test/submit%0d%0aInjected:%20x": "/submitInjected: x",
		// Wave-63 models folder folds a control-bearing
		// segment whole to {id} (integration update
		// 2026-12-17): stronger than stripping the ESC,
		// the ANSI payload never renders either way.
		"https://app.example.test/%1b[31msubmit":           "/{id}",
		"https://app.example.test/users/alice@example.com": "/users/{redacted}",
		"https://app.example.test/users/%34%32":            "/users/{id}",
		// Opaque-ID fold ({id}) rather than token fold:
		// either way the secret itself never renders.
		"https://app.example.test/reset/" + secret + secret: "/reset/{id}",
	} {
		ex := exchange(200, both, hdr())
		ex.URL = raw
		entries = Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Template != want {
			t.Errorf("url %q entries = %+v, want template %q", raw, entries, want)
			continue
		}
		d := entries[0].Detail()
		if strings.ContainsAny(d, "\r\n\x1b") || strings.Contains(d, secret) ||
			strings.Contains(d, "alice@example.com") {
			t.Errorf("url %q detail leaks/inject: %q", raw, d)
		}
	}
}

// Reordering exchanges or headers never changes the
// output; duplicate framing shapes aggregate once per
// label; malformed/huge inputs neither panic nor split.
func TestWave50DeterminismDuplicatesAndHuge(t *testing.T) {
	mk := func(method, url string, status int, req, resp []models.HeaderRecord) models.Exchange {
		ex := exchange(status, req, resp)
		ex.Method, ex.URL = method, url
		return ex
	}
	forward := []models.Exchange{
		mk("POST", "https://app.example.test/a", 200,
			hdr("content-length", "Content-Length", "transfer-encoding", "Transfer-Encoding"), hdr()),
		mk("GET", "https://app.example.test/b", 201,
			hdr("transfer_encoding", "x-transfer-encoding"), hdr()),
		mk("POST", "https://app.example.test/a", 400,
			hdr("content-length", "transfer-encoding"), hdr()),
		mk("PUT", "https://app.example.test/c", 500,
			hdr(), hdr("content-length", "content-length")),
	}
	reversed := []models.Exchange{
		mk("PUT", "https://app.example.test/c", 500,
			hdr(), hdr("content-length", "content-length")),
		mk("POST", "https://app.example.test/a", 400,
			hdr("transfer-encoding", "content-length"), hdr()),
		mk("GET", "https://app.example.test/b", 201,
			hdr("x-transfer-encoding", "transfer_encoding"), hdr()),
		mk("POST", "https://app.example.test/a", 200,
			hdr("Transfer-Encoding", "transfer-encoding", "Content-Length", "content-length"), hdr()),
	}
	a, b := Analyze(forward), Analyze(reversed)
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("reordering changed output:\nforward  = %+v\nreversed = %+v", a, b)
	}
	var dup Entry
	for _, e := range a {
		if e.Verdict == VerdictDuplicateFraming && e.Method == "POST" {
			dup = e
		}
	}
	if dup.Verdict == "" || !dup.Loud {
		t.Fatalf("entries = %+v, want loud duplicate framing", a)
	}
	// Both duplicate labels, sorted, on the aggregated entry.
	joined := strings.Join(dup.Headers, ",")
	if !strings.Contains(joined, "content-length (duplicate)") ||
		!strings.Contains(joined, "transfer-encoding (duplicate)") {
		t.Fatalf("duplicate headers = %v", dup.Headers)
	}

	// Present + absent duplicate is not a duplicate.
	entries := Analyze([]models.Exchange{exchange(200, []models.HeaderRecord{
		{Name: "content-length", Present: true},
		{Name: "content-length", Present: false},
	}, hdr())})
	if len(entries) != 0 {
		t.Fatalf("present+absent entries = %+v, want none", entries)
	}

	// Huge / malformed: many fillers, a giant header name,
	// thousands of duplicates, nonsense statuses and URLs.
	names := []string{"content-length", "transfer-encoding",
		strings.Repeat("x", 100000)}
	for i := 0; i < 20000; i++ {
		names = append(names, "x-filler")
	}
	huge := []models.Exchange{
		exchange(200, hdr(names...), hdr()),
		exchange(-1, hdr("content-length", "transfer-encoding"), hdr()),
		exchange(100000, hdr(), hdr("content-length", "transfer-encoding")),
	}
	huge[1].URL, huge[2].URL = "://%zz", ""
	first := Analyze(huge)
	second := Analyze(huge)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("huge input not deterministic:\n%+v\n%+v", first, second)
	}
	found := false
	for _, e := range first {
		if e.Verdict == VerdictCLTEBothServed && e.Template == "/submit" {
			found = true
		}
		if strings.Contains(e.Detail(), strings.Repeat("x", 1000)) {
			t.Fatalf("detail echoes giant header name: %.200q", e.Detail())
		}
	}
	if !found {
		t.Fatalf("huge entries = %+v, want CL+TE served on /submit", first)
	}

	dups := make([]string, 0, 5000)
	for i := 0; i < 5000; i++ {
		dups = append(dups, "content-length")
	}
	entries = Analyze([]models.Exchange{exchange(200, hdr(dups...), hdr())})
	if len(entries) != 1 || entries[0].Verdict != VerdictDuplicateFraming ||
		entries[0].Hits != 1 || len(entries[0].Headers) != 1 {
		t.Fatalf("5000 duplicates = %+v, want one duplicate entry, one hit", entries)
	}
}
