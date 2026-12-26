package fetchguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 5: quoted/commented/regex fetch text and
// lookalike identifiers are inert.
func TestHardeningInertContexts(t *testing.T) {
	body := `<script>
// fetch("https://api.other.example.test/x", {credentials: "include"})
/* fetch("https://api.other.example.test/x", {credentials: "include"}) */
const s = "fetch('https://api.other.example.test/x', {credentials: 'include'})";
const r = /fetch\("https:\/\/api\.other\.example\.test\/x"\)/;
$fetch("https://api.other.example.test/x", {credentials: "include"});
fetch$("https://api.other.example.test/x", {credentials: "include"});
fetch("/api/me");
</script><!-- fetch("https://api.other.example.test/x", {credentials: "include"}) -->`
	entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

// Options are judged as JavaScript evaluates them: last
// duplicate wins, nested objects do not leak options,
// quoted/escaped keys and template values count, a spread
// of a literal object merges, and option-shaped text in a
// comment or string inside the call is inert.
func TestHardeningOptionSemantics(t *testing.T) {
	cross := "https://api.other.example.test/x"
	cases := []struct {
		body string
		want string
	}{
		{`<script>fetch("` + cross + `", {credentials: "include", credentials: "omit"})</script>`, VerdictCrossOrigin},
		{`<script>fetch("` + cross + `", {credentials: "omit", credentials: "include"})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>fetch("` + cross + `", {headers: {credentials: "include"}})</script>`, VerdictCrossOrigin},
		{"<script>fetch(\"" + cross + "\", {\"credentials\": `include`})</script>", VerdictCredentialedCrossOrigin},
		{`<script>fetch("` + cross + `", {credenti\u0061ls: "incl\u0075de"})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>fetch("` + cross + `", {...{credentials: "include"}})</script>`, VerdictCredentialedCrossOrigin},
		{`<script>fetch("` + cross + `", {credentials: "include", ...opts})</script>`, VerdictCrossOrigin},
		{`<script>fetch("` + cross + `", {headers: {"x-note": "credentials: \"include\""}})</script>`, VerdictCrossOrigin},
		{`<script>fetch("` + cross + `", {mode: "no-cors", mode: "cors"})</script>`, VerdictCrossOrigin},
		{`<script>fetch("` + cross + `", {mode: "cors", mode: "no-cors"})</script>`, VerdictNoCORS},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", tc.body)})
		if len(entries) != 1 || entries[0].Verdict != tc.want {
			t.Errorf("%s => %+v, want %s", tc.body, entries, tc.want)
		}
	}
}

// Executed spellings: bracket/globalThis/optional-call,
// unicode-escaped identifier, concatenated and escaped
// literals, NBSP as JS whitespace.
func TestHardeningExecutedSpellings(t *testing.T) {
	bodies := []string{
		`<script>window["fetch"]("http://app.example.test/x")</script>`,
		`<script>globalThis.fetch("http://app.example.test/x")</script>`,
		`<script>fetch?.("http://app.example.test/x")</script>`,
		`<script>f\u0065tch("http://app.example.test/x")</script>`,
		`<script>fetch("http:" + "//app.example.test/x")</script>`,
		`<script>fetch("\x68ttp://app.example.test/x")</script>`,
		"<script>fetch\u00a0(\"http://app.example.test/x\")</script>",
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

// Browser URL cleanup plus huge/concurrent safety. A
// literal glued to a dynamic part is not a literal target.
func TestHardeningURLBoundariesHugeConcurrent(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/a", `<script>fetch("https:\\\\api.other.example.test\\x", {credentials: "include"})</script>`),
		page("https://app.example.test/a", `<script>fetch("https://app.example.test:0443/x", {credentials: "include"})</script>`),
		page("https://127.0.0.1/a", `<script>fetch("https://0x7f000001/x", {credentials: "include"})</script>`),
		page("https://app.example.test/a", `<script>fetch("https://app.example.test/" + path, {credentials: "include"})</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictCredentialedCrossOrigin]; e.Hits != 1 {
		t.Fatalf("credentialed = %+v entries=%+v", e, entries)
	}
	// Origin-scoped aggregation (review 2026-12-26):
	// app.example.test and 127.0.0.1 are separate entries.
	sameHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictSameOrigin {
			sameHits += e.Hits
		}
	}
	if sameHits != 2 {
		t.Fatalf("same hits = %d entries=%+v", sameHits, entries)
	}
	body := "<script>" + strings.Repeat("var x=1;", 20000) + `fetch("/api/me")</script>`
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

// Adversarial lexing/options corpus: escapes, regex vs
// division, template interpolation, unterminated
// constructs, and option shapes that are not plain
// literal objects.
func TestHardeningLexingCorpus(t *testing.T) {
	bodies := []string{
		`<script>var a='\b\f\v\0\101\x41Aé\ud83d\ude00';fetch("/api")</script>`,
		"<script>var a='line\\\ncontinuation';fetch(\"/api\")</script>",
		`<script>function f(){return /fetch\("https:\/\/x"\)/;}fetch("/api")</script>`,
		`<script>var t=typeof /x/;var u=a/b/c;var v=/[/]/g;fetch("/api")</script>`,
		"<script>var s=`pre ${fetch(\"/api\")} post`;</script>",
		"<script>var s='unterminated\nfetch(\"/api\")</script>",
		`<script>var s="\uZZZZ\u{110000}\u{}";fetch("/api")</script>`,
		`<script>window["fetx"]("https://api.other.example.test/x");window[name]("https://api.other.example.test/x");fetch("/api")</script>`,
		`<script>fetch();fetch(123);fetch("/api".length);fetch("/api")</script>`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		if e := verdicts(entries)[VerdictSameOrigin]; e.Hits != 1 {
			t.Errorf("%q => %+v, want one same-origin hit", body, entries)
		}
	}
	cross := "https://api.other.example.test/x"
	for _, opts := range []string{
		`{credentials}`, `{[key]: "include"}`, `{...opts, credentials: "omit"}`,
		`{credentials() { return "include"; }}`, `{123: "include"}`,
		`{}`, `opts`, `[]`, `"include"`, `{credentials: "include",}`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/a", `<script>fetch("`+cross+`", `+opts+`)</script>`),
		})
		want := VerdictCrossOrigin
		if opts == `{credentials: "include",}` {
			want = VerdictCredentialedCrossOrigin
		}
		if len(entries) != 1 || entries[0].Verdict != want {
			t.Errorf("opts %s => %+v, want %s", opts, entries, want)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://[::1]/a", `<script>fetch("https://[0:0::1]/x", {credentials: "include"})</script>`),
		page("https://127.0.0.1/a", `<script>fetch("https://0177.0.0.1/x", {credentials: "include"})</script>`),
	})
	ipHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictSameOrigin {
			ipHits += e.Hits
		}
	}
	if ipHits != 2 {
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
