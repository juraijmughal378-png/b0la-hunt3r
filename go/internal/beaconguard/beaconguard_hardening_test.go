package beaconguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 5: code quoted in comments, strings,
// regex literals or template text is inert; lookalike
// identifiers ($navigator, sendBeacon$) are not the API.
func TestHardeningInertContexts(t *testing.T) {
	body := `<script>
// navigator.sendBeacon("http://app.example.test/x", d)
/* navigator.sendBeacon("http://app.example.test/x", d) */
const s = "navigator.sendBeacon('http://app.example.test/x', d)";
const r = /navigator\.sendBeacon\("http:\/\/app\.example\.test\/x"\)/;
const t = ` + "`navigator.sendBeacon('http://app.example.test/x', d)`" + `;
$navigator.sendBeacon("http://app.example.test/x", d);
navigator.sendBeacon$("http://app.example.test/x", d);
navigator.sendBeacon("/collect", d);
</script><!-- navigator.sendBeacon("http://app.example.test/x", d) -->`
	entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

// Spellings a browser executes must inventory: unicode-
// escaped identifiers, bracket notation, optional chain,
// parenthesised and concatenated literals, JS escapes in
// the literal itself.
func TestHardeningExecutedSpellings(t *testing.T) {
	bodies := []string{
		`<script>navigator.sendBe\u0061con("http://app.example.test/x", d)</script>`,
		`<script>navigator["sendBeacon"]("http://app.example.test/x", d)</script>`,
		`<script>navigator?.sendBeacon("http://app.example.test/x", d)</script>`,
		`<script>navigator.sendBeacon(("http://app.example.test/x"), d)</script>`,
		`<script>navigator.sendBeacon("http:" + "//app.example.test/x", d)</script>`,
		`<script>navigator.sendBeacon("\x68ttp://app.example.test/x", d)</script>`,
		"<script>navigator\u00a0.\u00a0sendBeacon(\"http://app.example.test/x\", d)</script>",
	}
	var exchanges []models.Exchange
	for _, b := range bodies {
		exchanges = append(exchanges, page("https://app.example.test/a", b))
	}
	e := verdicts(Analyze(exchanges))[VerdictHTTPDowngrade]
	if !e.Loud || e.Hits != len(bodies) {
		t.Fatalf("downgrade = %+v, want %d hits", e, len(bodies))
	}
}

// URL classification follows browser cleanup: backslash
// separators, leading-zero default ports, WHATWG IPv4
// spellings; a literal glued to a dynamic part is not a
// literal target.
func TestHardeningURLBoundaries(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https:\\\\tracker.other.example.test\\p", d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("\\\\tracker.other.example.test\\p", d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://app.example.test:0443/p", d)</script>`),
		page("https://127.0.0.1/a", `<script>navigator.sendBeacon("https://127.1/p", d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://app.example.test:0/p", d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://app.example.test@tracker.other.example.test/p", d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://app.example.test/" + path, d)</script>`),
	})
	// Aggregation is origin-scoped (2026-12-26), so sum
	// hits per verdict across entries.
	hits := map[string]int{}
	for _, e := range entries {
		hits[e.Verdict] += e.Hits
	}
	if hits[VerdictCrossOrigin] != 4 {
		t.Fatalf("cross hits = %d entries=%+v", hits[VerdictCrossOrigin], entries)
	}
	if hits[VerdictSameOrigin] != 2 {
		t.Fatalf("same hits = %d entries=%+v", hits[VerdictSameOrigin], entries)
	}
}

// Huge bodies and concurrent use stay bounded and race-free.
func TestHardeningHugeAndConcurrent(t *testing.T) {
	body := "<script>" + strings.Repeat("var x=1;", 20000) +
		`navigator.sendBeacon("/collect", d)</script>`
	exchanges := []models.Exchange{page("https://app.example.test/a", body)}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := Analyze(exchanges); len(got) != 1 || got[0].Hits != 1 {
				t.Errorf("concurrent Analyze = %+v", got)
			}
		}()
	}
	wg.Wait()
}

// Adversarial lexing corpus: escapes, regex/division
// disambiguation, template interpolation, unterminated
// constructs and invalid IP spellings must neither panic
// nor manufacture/hide the real call that follows.
func TestHardeningLexingCorpus(t *testing.T) {
	bodies := []string{
		`<script>var a='\b\f\v\0\101\x41Aé\ud83d\ude00';navigator.sendBeacon("/c",d)</script>`,
		"<script>var a='line\\\ncontinuation';navigator.sendBeacon(\"/c\",d)</script>",
		`<script>function f(){return /navigator\.sendBeacon\("http:\/\/x"\)/;}navigator.sendBeacon("/c",d)</script>`,
		`<script>var t=typeof /x/;var u=a/b/c;var v=/[/]/g;navigator.sendBeacon("/c",d)</script>`,
		"<script>var s=`pre ${navigator.sendBeacon(\"/c\",d)} post`;</script>",
		"<script>var s=`a ${ {x:`b ${1} c`} } d`;navigator.sendBeacon(\"/c\",d)</script>",
		"<script>var s='unterminated\nnavigator.sendBeacon(\"/c\",d)</script>",
		`<script>var s="\uZZZZ\u{110000}\u{}";navigator.sendBeacon("/c",d)</script>`,
		`<script>éNavigator.sendBeacon("http://app.example.test/x",d);navigator.sendBeacon("/c",d)</script>`,
		`<script>navigator["sendBeacox"]("http://app.example.test/x",d);navigator[name]("http://app.example.test/x",d);navigator.sendBeacon("/c",d)</script>`,
		`<script>navigator.sendBeacon();navigator.sendBeacon(123,d);navigator.sendBeacon("/c".length,d);navigator.sendBeacon("/c",d)</script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		if e := verdicts(entries)[VerdictSameOrigin]; e.Hits != 1 {
			t.Errorf("%q => %+v, want one same-origin hit", body, entries)
		}
		if _, ok := verdicts(entries)[VerdictHTTPDowngrade]; ok {
			t.Errorf("%q => %+v, want no downgrade", body, entries)
		}
	}
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>/* unterminated navigator.sendBeacon("http://app.example.test/x",d)</script>`),
	}); len(entries) != 0 {
		t.Fatalf("unterminated comment = %+v", entries)
	}
	// Invalid/odd IP spellings: WHATWG folds the valid
	// ones, the rest stay distinct hosts.
	entries := Analyze([]models.Exchange{
		page("https://[::1]/a", `<script>navigator.sendBeacon("https://[0:0::1]/c",d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://999.1.1.1/c",d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://1.2.3.4.5/c",d)</script>`),
		page("https://app.example.test/a", `<script>navigator.sendBeacon("https://0177.0.0.1/c",d)</script>`),
		page("https://127.0.0.1/a", `<script>navigator.sendBeacon("https://0177.0.0.1/c",d)</script>`),
	})
	by := verdicts(entries)
	if by[VerdictSameOrigin].Hits != 2 || by[VerdictCrossOrigin].Hits != 3 {
		t.Fatalf("ip spellings = %+v", entries)
	}
}

// Direct lexer tables: every escape spelling, invalid
// unicode escapes, IPv4 canonicalisation edges and
// placeholder/boundary helpers.
func TestHardeningLexerDirect(t *testing.T) {
	escapes := map[string]string{
		`\n`: "\n", `\t`: "\t", `\r`: "\r", `\b`: "\b",
		`\f`: "\f", `\v`: "\v", `\x41`: "A",
		`\u{1F600}`: "\U0001F600", `\101`: "A", `\0`: "\x00",
		`\/`: "/", `\xZZ`: "x", "\\\n": "", "\\\r\n": "",
	}
	for in, want := range escapes {
		if got, _ := decodeEscape(in, 0); got != want {
			t.Errorf("decodeEscape(%q) = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{`\uZZZZ`, `\u{110000}`, `\u{}`, `\u12`} {
		if _, _, ok := decodeUnicodeEscape(in, 0); ok {
			t.Errorf("decodeUnicodeEscape(%q) unexpectedly ok", in)
		}
	}
	for host, want := range map[string]string{
		"127.1": "127.0.0.1", "0x7f000001": "127.0.0.1",
		"2130706433": "127.0.0.1", "0177.0.0.1": "127.0.0.1",
		"1.2.3": "1.2.0.3", "0": "0.0.0.0",
	} {
		if got, ok := canonicalIPv4(host); !ok || got != want {
			t.Errorf("canonicalIPv4(%q) = %q,%v want %s", host, got, ok, want)
		}
	}
	for _, host := range []string{"", "1.2.3.4.5", "999.1.1.1",
		"1..2", "example.test", "0x100000000", "08.1.1.1", "1.2.3.256"} {
		if _, ok := canonicalIPv4(host); ok {
			t.Errorf("canonicalIPv4(%q) unexpectedly ok", host)
		}
	}
	if code, lits := lexJS("<!-- unterminated"); len(lits) != 0 || code == "" {
		t.Errorf("lexJS unterminated comment = %q %v", code, lits)
	}
	if !regexAllowed(0, "return") || regexAllowed('a', "value") ||
		!regexAllowed('(', "") {
		t.Errorf("regexAllowed mismatch")
	}
	if got := scanRegex("/abc", 0); got != 4 {
		t.Errorf("scanRegex unterminated = %d", got)
	}
	if _, _, ok := literalPrimary("\x0199\x02", 0, nil); ok {
		t.Errorf("literalPrimary bad placeholder ok")
	}
	if _, ok := placeholderValue("99", 0, 2, nil); ok {
		t.Errorf("placeholderValue bad index ok")
	}
	if !identBefore("éx", 2) || identBefore(" x", 1) || identBefore("x", 0) {
		t.Errorf("identBefore mismatch")
	}
	if prevNonSpace("  ", 2) != 0 || prevNonSpace("a ", 2) != 'a' {
		t.Errorf("prevNonSpace mismatch")
	}
}
