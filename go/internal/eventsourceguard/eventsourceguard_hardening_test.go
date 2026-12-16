package eventsourceguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 5: quoted/commented/regex EventSource
// text and lookalike identifiers are inert.
func TestHardeningInertContexts(t *testing.T) {
	body := `<script>
// new EventSource("https://api.other.example.test/s", {withCredentials: true})
/* new EventSource("https://api.other.example.test/s", {withCredentials: true}) */
const s = "new EventSource('https://api.other.example.test/s', {withCredentials: true})";
const r = /new EventSource\("https:\/\/api\.other\.example\.test\/s"\)/;
new $EventSource("https://api.other.example.test/s", {withCredentials: true});
new EventSource$ ("https://api.other.example.test/s", {withCredentials: true});
new EventSource("/stream");
</script><!-- new EventSource("https://api.other.example.test/s", {withCredentials: true}) -->`
	entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

// withCredentials is judged as WebIDL boolean conversion
// evaluates it: last duplicate wins, nested objects do
// not leak, quoted keys count, truthy spellings count,
// falsy spellings do not.
func TestHardeningOptionSemantics(t *testing.T) {
	cross := "https://api.other.example.test/s"
	cases := []struct {
		body string
		want string
	}{
		{`<script>new EventSource("` + cross + `", {withCredentials: true, withCredentials: false})</script>`, VerdictCrossOrigin},
		{`<script>new EventSource("` + cross + `", {withCredentials: false, withCredentials: true})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>new EventSource("` + cross + `", {nested: {withCredentials: true}})</script>`, VerdictCrossOrigin},
		{`<script>new EventSource("` + cross + `", {"withCredentials": true})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>new EventSource("` + cross + `", {withCredentials: !0})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>new EventSource("` + cross + `", {withCredentials: 1})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>new EventSource("` + cross + `", {withCredentials: "false"})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>new EventSource("` + cross + `", {withCredentials: 0})</script>`, VerdictCrossOrigin},
		{`<script>new EventSource("` + cross + `", {...{withCredentials: true}})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>new EventSource("` + cross + `", {withCredentials: true, ...opts})</script>`, VerdictCrossOrigin},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", tc.body)})
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Errorf("%s => %+v, want %s", tc.body, entries, tc.want)
		}
	}
}

// Executed spellings: globalThis/bracket constructor,
// unicode-escaped identifier, concatenated and escaped
// literals, NBSP as JS whitespace.
func TestHardeningExecutedSpellings(t *testing.T) {
	bodies := []string{
		`<script>new globalThis.EventSource("http://app.example.test/s")</script>`,
		`<script>new window["EventSource"]("http://app.example.test/s")</script>`,
		`<script>new EventSour\u0063e("http://app.example.test/s")</script>`,
		`<script>new EventSource("http:" + "//app.example.test/s")</script>`,
		`<script>new EventSource("\x68ttp://app.example.test/s")</script>`,
		"<script>new\u00a0EventSource(\"http://app.example.test/s\")</script>",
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

// Browser URL cleanup plus huge/concurrent safety.
func TestHardeningURLBoundariesHugeConcurrent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>new EventSource("https:\\\\api.other.example.test\\s", {withCredentials: true})</script>`),
		page("https://app.example.test/a", `<script>new EventSource("https://app.example.test:0443/s", {withCredentials: true})</script>`),
		page("https://127.0.0.1/a", `<script>new EventSource("https://2130706433/s", {withCredentials: true})</script>`),
		page("https://app.example.test/a", `<script>new EventSource("https://app.example.test/" + path, {withCredentials: true})</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCredentialedCrossOrigin]; e.Hits != 1 {
		t.Fatalf("credentialed = %+v entries=%+v", e, entries)
	}
	if e := by[VerdictSameOrigin]; e.Hits != 2 {
		t.Fatalf("same = %+v entries=%+v", e, entries)
	}
	body := "<script>" + strings.Repeat("var x=1;", 20000) + `new EventSource("/s")</script>`
	exchanges := []models.Exchange{page("https://app.example.test/a", body)}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := Analyze(exchanges); len(got) != 1 {
				t.Errorf("concurrent Analyze = %+v", got)
			}
		}()
	}
	wg.Wait()
}

// Adversarial lexing/options corpus, including every
// truthy/falsy literal spelling for withCredentials.
func TestHardeningLexingCorpus(t *testing.T) {
	bodies := []string{
		`<script>var a='\b\f\v\0\101\x41Aé\ud83d\ude00';new EventSource("/s")</script>`,
		`<script>function f(){return /new EventSource\("https:\/\/x"\)/;}new EventSource("/s")</script>`,
		"<script>var s=`pre ${new EventSource(\"/s\")} post`;</script>",
		"<script>var s='unterminated\nnew EventSource(\"/s\")</script>",
		`<script>new window["EventSourx"]("https://api.other.example.test/s");new EventSource("/s")</script>`,
		`<script>new EventSource();new EventSource(123);new EventSource("/s")</script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		if e := verdicts(entries)[VerdictSameOrigin]; e.Hits != 1 {
			t.Errorf("%q => %+v, want one same-origin hit", body, entries)
		}
	}
	cross := "https://api.other.example.test/s"
	truthy := []string{`!!true`, `-1`, `{}`, `[]`, `!false`, `2.5`}
	falsy := []string{`!true`, `0.0`, `null`, `undefined`, `NaN`, `""`, `flag`, `void 0`}
	for _, v := range truthy {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `<script>new EventSource("`+cross+`", {withCredentials: `+v+`})</script>`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCredentialedCrossOrigin {
			t.Errorf("withCredentials %s => %+v, want credentialed", v, entries)
		}
	}
	for _, v := range falsy {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `<script>new EventSource("`+cross+`", {withCredentials: `+v+`})</script>`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOrigin {
			t.Errorf("withCredentials %s => %+v, want cross-origin", v, entries)
		}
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

// Direct options-parser tables.
func TestHardeningOptionsDirect(t *testing.T) {
	if got := parseOptions(`"/x"`, nil); got != nil {
		t.Errorf("parseOptions one arg = %v", got)
	}
	for _, window := range []string{
		`"/x", opts`, `"/x", {`, `"/x", {a:1} extra`,
		`"/x", {credentials, mode: "cors"}`,
		`"/x", {[k]: 1, credentials: "include"}`,
		`"/x", {...{credentials: "include"}, mode: "no-cors"}`,
	} {
		_ = parseOptions(window, nil)
	}
	opts := parseOptions(`"/x", {...{credentials: "include"}, mode: "no-cors"}`, nil)
	if opts["credentials"].raw != `"include"` || opts["mode"].raw != `"no-cors"` {
		t.Errorf("spread merge = %v", opts)
	}
	if _, ok := optionKey("123", nil); ok {
		t.Errorf("optionKey numeric ok")
	}
	if isIdent("") || isIdent("1a") || !isIdent("_a$1") {
		t.Errorf("isIdent mismatch")
	}
	if matchingBrace("{a", 0) != -1 || topLevelIndex("a:b", ':') != 1 ||
		topLevelIndex("{a:b}", ':') != -1 {
		t.Errorf("brace/colon helpers mismatch")
	}
}
