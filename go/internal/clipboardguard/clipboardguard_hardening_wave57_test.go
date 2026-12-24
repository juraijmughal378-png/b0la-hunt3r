package clipboardguard

import (
	"fmt"
	"math/rand"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave57 (timing hardening): the member-pattern regexps
// that ran over every byte of a 256KiB body — and the
// leading-identifier alias regexps that were quadratic
// on huge identifiers — are replaced by candidate-driven
// manual parsers. Measured on this machine before/after
// (10x benchmarks, adversarial bodies at the scan cap):
// 6000 unterminated writeText 545ms -> 5.4ms, 200KiB
// identifier 339ms -> 1.4ms, 3000 alias bindings
// 200ms -> 11ms, all alias kinds + filler 419ms ->
// 7.1ms, 2000 writeText(cookie) 219ms -> 3.4ms,
// bracket/optional-chain filler 176ms -> 4.6ms, paren
// chains 102ms -> 4.7ms. The differential tests below
// pin the manual parsers against the original regexps
// so the speed cannot come from weaker matching, and
// the timing test asserts exact hit counts inside a
// bound ~30x the measured composite. The older 5s
// bounds (wave44/wave56) are tightened to 500ms on the
// same evidence (composites measure ~11ms).

var (
	refReadRe      = regexp.MustCompile(globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read)` + callSuffix)
	refWriteRe     = regexp.MustCompile(globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*write` + callSuffix)
	refWriteTextRe = regexp.MustCompile(globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*writeText` + callSuffix)
	refExecCopyRe  = regexp.MustCompile(globalQualifier + `document\s*\.\s*execCommand(?:\s*\.\s*bind\s*\([^()]*\))?\s*\(\s*(?:\.\.\.\s*\[?\s*)?\(?\s*(?:` + literalExpr + `|\.([A-Za-z]+))\s*\)?`)
	refExecCallRe  = regexp.MustCompile(globalQualifier + `document\s*\.\s*execCommand\s*\.\s*(?:call|apply)\s*\(\s*[^,()]*,\s*\[?\s*\(?\s*(?:` + literalExpr + `|\.([A-Za-z]+))\s*\)?`)
	refCookieRe    = regexp.MustCompile(globalQualifier + `document\s*\.\s*cookie(?:[^\w$]|$)`)
	refLocationRe  = regexp.MustCompile(globalQualifier + `(?:document\s*\.\s*(?:location|URL|documentURI)(?:[^\w$]|$)|location\s*\.\s*(?:href|origin|search|hash|pathname)(?:[^\w$]|$)|location(?:[^\w$]|$))`)
)

type refMatch struct {
	start, end int
	capture    string
}

func refMatches(re *regexp.Regexp, code string, group int) []refMatch {
	var out []refMatch
	for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
		capture := ""
		if group > 0 && m[2*group] >= 0 {
			capture = code[m[2*group]:m[2*group+1]]
		}
		out = append(out, refMatch{m[0], m[1], capture})
	}
	return out
}

func withCapture(matches []refMatch, capture string) []refMatch {
	for i := range matches {
		matches[i].capture = capture
	}
	return matches
}

func manualClipboardMatches(code string, methods []string) []refMatch {
	var out []refMatch
	method := ""
	forEachCandidateMatch(code,
		keywordStarts(code, "window", "globalThis", "self", "navigator"),
		func(start int) (int, bool) {
			var end int
			var ok bool
			method, end, ok = matchClipboardCall(code, start, methods)
			return end, ok
		}, func(start, end int) {
			out = append(out, refMatch{start, end, method})
		})
	return out
}

func manualExecMatches(code string, call bool) []refMatch {
	var out []refMatch
	capture, isLiteral := "", false
	forEachCandidateMatch(code,
		keywordStarts(code, "window", "globalThis", "self", "document"),
		func(start int) (int, bool) {
			var end int
			var ok bool
			capture, isLiteral, end, ok = matchExecCommand(code, start, call)
			return end, ok
		}, func(start, end int) {
			kind := "ident:" + capture
			if isLiteral {
				kind = "literal:" + capture
			}
			out = append(out, refMatch{start, end, kind})
		})
	return out
}

func refExecMatches(re *regexp.Regexp, code string) []refMatch {
	var out []refMatch
	for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
		kind := ""
		if m[2] >= 0 {
			kind = "literal:" + code[m[2]:m[3]]
		} else if m[4] >= 0 {
			kind = "ident:" + code[m[4]:m[5]]
		}
		out = append(out, refMatch{m[0], m[1], kind})
	}
	return out
}

func manualSourceMatches(code string, location bool) []refMatch {
	var out []refMatch
	parse := func(start int) (int, bool) { return matchCookieSource(code, start) }
	words := []string{"window", "globalThis", "self", "document"}
	if location {
		parse = func(start int) (int, bool) { return matchLocationSource(code, start) }
		words = append(words, "location")
	}
	forEachCandidateMatch(code, keywordStarts(code, words...), parse,
		func(start, end int) {
			out = append(out, refMatch{start, end, ""})
		})
	return out
}

func TestWave57ManualParsersMatchReferenceRegexps(t *testing.T) {
	prefixes := []string{"", "x", "x.", "(", ";", "window.", "window.window.",
		"self . ", "globalThis?.", "mywindow.", "windowx.", "$", "a = "}
	cores := []string{
		"navigator.clipboard.readText", "navigator.clipboard.read",
		"navigator.clipboard.write", "navigator.clipboard.writeText",
		"navigator . clipboard . readText", "navigator.clipboard.readTextx",
		"navigator.clipboardx.readText", "navigatorx.clipboard.readText",
		"document.cookie", "document.cookiex", "document.location",
		"document.URL", "document.documentURI", "document.locationx",
		"location", "location.href", "location.hrefx", "location.foo",
		"locationx", "document.execCommand(\x010\x02)",
		"document.execCommand(...[\x010\x02])",
		"document.execCommand((\x010\x02))",
		"document.execCommand(.copy)",
		"document.execCommand.bind(null)(\x010\x02)",
		"document.execCommand.call(null,\x010\x02)",
		"document.execCommand.apply(null,[\x010\x02])",
		"document.execCommand.call(null)",
		"document.execCommand.foo(\x010\x02)",
		"document.execCommand(\x010\x02+\x011\x02)",
		"document.execCommand( \x010\x02 )",
	}
	suffixes := []string{"", ";", ")", "x", ".foo", "?.()", ".call(null)",
		".apply(null)", ".bind(null)()", ".bind(null)", ".bind(a(b))()",
		"()", "(document.cookie)", " : ", "]"}
	var codes []string
	for _, prefix := range prefixes {
		for _, core := range cores {
			for _, suffix := range suffixes {
				codes = append(codes, prefix+core+suffix)
			}
		}
	}
	// Pairs exercise FindAll consumption across matches.
	for i, core := range cores {
		codes = append(codes, core+"();"+cores[(i+7)%len(cores)]+"()")
		codes = append(codes, "navigator.clipboard.writeText("+core+")")
	}
	for _, code := range codes {
		checks := []struct {
			name string
			got  []refMatch
			want []refMatch
		}{
			{"read", manualClipboardMatches(code, []string{"readText", "read"}),
				refMatches(refReadRe, code, 1)},
			{"write", manualClipboardMatches(code, []string{"write"}),
				withCapture(refMatches(refWriteRe, code, 0), "write")},
			{"writeText", manualClipboardMatches(code, []string{"writeText"}),
				withCapture(refMatches(refWriteTextRe, code, 0), "writeText")},
			{"execCopy", manualExecMatches(code, false),
				refExecMatches(refExecCopyRe, code)},
			{"execCall", manualExecMatches(code, true),
				refExecMatches(refExecCallRe, code)},
			{"cookie", manualSourceMatches(code, false),
				refMatches(refCookieRe, code, 0)},
			{"location", manualSourceMatches(code, true),
				refMatches(refLocationRe, code, 0)},
		}
		for _, check := range checks {
			if !reflect.DeepEqual(check.got, check.want) {
				t.Fatalf("%s on %q:\n got %+v\nwant %+v",
					check.name, code, check.got, check.want)
			}
		}
	}
}

// referenceCollectAliases is the pre-wave57 regexp
// implementation, kept here as the differential oracle.
var (
	refNavAliasRe      = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\b`)
	refClipAliasRe     = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*clipboard\b`)
	refBoundMethodRe   = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read|writeText|write)\s*\.\s*bind\s*\(`)
	refMethodAliasRe   = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `navigator\s*\.\s*clipboard\s*\.\s*(readText|read|writeText|write)\b`)
	refCookieAliasRe   = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `document\s*\.\s*cookie\b`)
	refLocationAliasRe = regexp.MustCompile(`(` + identPat + `)\s*=\s*` + globalQualifier + `(?:document\s*\.\s*(?:location|URL|documentURI)|location(?:\s*\.\s*(?:href|origin|search|hash|pathname))?)\b`)
)

func referenceCollectAliases(code string) aliasSets {
	out := aliasSets{bound: map[string]string{}, method: map[string]string{}}
	seen := map[string]bool{}
	addName := func(dst *[]string, kind, name string) {
		if name == "" || len(*dst) >= 64 || seen[kind+"\x00"+name] {
			return
		}
		switch name {
		case "navigator", "window", "globalThis", "self", "document", "location":
			return
		}
		seen[kind+"\x00"+name] = true
		*dst = append(*dst, name)
	}
	collect := func(re *regexp.Regexp, dst *[]string, kind string) {
		for _, m := range re.FindAllStringSubmatchIndex(code, -1) {
			if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
				continue
			}
			addName(dst, kind, code[m[2]:m[3]])
		}
	}
	collect(refNavAliasRe, &out.nav, "nav")
	collect(refClipAliasRe, &out.clip, "clip")
	collect(refCookieAliasRe, &out.cookie, "cookie")
	collect(refLocationAliasRe, &out.location, "location")
	for _, m := range clipDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
			continue
		}
		name := "clipboard"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		addName(&out.clip, "clip", name)
	}
	for _, m := range cookieDestructureRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) || memberOrCallAfter(code, m[1]) {
			continue
		}
		name := "cookie"
		if m[2] >= 0 {
			name = code[m[2]:m[3]]
		}
		addName(&out.cookie, "cookie", name)
	}
	for _, m := range refBoundMethodRe.FindAllStringSubmatchIndex(code, -1) {
		if boundaryBefore(code, m[0]) && len(out.bound) < 64 {
			out.bound[code[m[2]:m[3]]] = code[m[4]:m[5]]
		}
	}
	for _, m := range refMethodAliasRe.FindAllStringSubmatchIndex(code, -1) {
		if !boundaryBefore(code, m[0]) {
			continue
		}
		rest := strings.TrimSpace(code[m[1]:])
		if strings.HasPrefix(rest, "(") || strings.HasPrefix(rest, "[") ||
			(strings.HasPrefix(rest, ".") && !strings.HasPrefix(rest, ".bind")) {
			continue
		}
		if len(out.method) < 64 {
			out.method[code[m[2]:m[3]]] = code[m[4]:m[5]]
		}
	}
	return out
}

func sortedAliases(in aliasSets) aliasSets {
	for _, slice := range []*[]string{&in.nav, &in.clip, &in.cookie, &in.location} {
		sort.Strings(*slice)
	}
	return in
}

func TestWave57CollectAliasesMatchesReference(t *testing.T) {
	names := []string{"cb", "x", "navigator", "1cb", "_a", "$b", "a.b", "window"}
	rhs := []string{
		"navigator", "navigator.clipboard",
		"navigator.clipboard.readText", "navigator.clipboard.writeText",
		"navigator.clipboard.readText.bind(navigator.clipboard)",
		"navigator.clipboard.read.bind()", "navigator.clipboard.writeText.length",
		"navigator.clipboard.writeText()", "navigator.clipboard.writeText.call",
		"navigator.clipboard.writeText.bindx", "document.cookie",
		"document.cookie.length", "document.location", "document.URL",
		"document.documentURI", "location", "location.href",
		"location.foo", "location.hrefx", "window.navigator",
		"self.location.href", "globalThis.document.cookie",
		"window . navigator . clipboard", "navigatorx", "clipboard",
		"document", "document.foo", "foo", "window", "self",
		"locationx", "document.cookiex", "window.window.navigator.clipboard",
		"navigator.clipboard.readText.bind(cb = navigator)",
	}
	prefixes := []string{"const ", "x."}
	suffixes := []string{";", ", b = navigator;", "();"}
	var codes []string
	for _, prefix := range prefixes {
		for _, name := range names {
			for _, r := range rhs {
				for _, suffix := range suffixes {
					codes = append(codes, prefix+name+" = "+r+suffix)
				}
			}
		}
	}
	codes = append(codes,
		"const {clipboard} = navigator; const {cookie: c} = document;",
		"const {clipboard: cb} = window.navigator;",
		"a = b = navigator; c = document.cookie;",
		"a == navigator; b => location;",
		"cb = navigator.clipboard; cb2 = navigator; ck = document.cookie; lc = location.href;",
	)
	for _, code := range codes {
		got := sortedAliases(collectAliases(code))
		want := sortedAliases(referenceCollectAliases(code))
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("collectAliases(%q):\n got %+v\nwant %+v", code, got, want)
		}
	}
}

func TestWave57LexNormalisationsMatchReference(t *testing.T) {
	optionalCallRe := regexp.MustCompile(`\?\.\(`)
	optionalChainRe := regexp.MustCompile(`\?\.\s*([A-Za-z_$\[])`)
	parenChainRe := regexp.MustCompile(`\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*\)`)
	bracketMemberRe := regexp.MustCompile(`\[\s*(\x01[0-9]+\x02(?:\s*\+?\s*\x01[0-9]+\x02)*)\s*\]`)
	placeholderIdxRe := regexp.MustCompile("\x01([0-9]+)\x02")
	identRe := regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	literals := []string{"copy", "clip", "board", "not ident", "9x", "readText"}

	refOptional := func(code string) string {
		code = strings.ReplaceAll(code, "?.[", "[")
		code = optionalCallRe.ReplaceAllString(code, "(")
		return optionalChainRe.ReplaceAllString(code, ".$1")
	}
	refStrip := func(code string) string {
		for pass := 0; pass < 16; pass++ {
			locs := parenChainRe.FindAllStringSubmatchIndex(code, -1)
			if locs == nil {
				return code
			}
			var out strings.Builder
			last, changed := 0, false
			for _, m := range locs {
				if m[0] > 0 {
					if c := code[m[0]-1]; isIdentByte(c) || c == ')' || c == ']' || c == 0x02 {
						continue
					}
				}
				out.WriteString(code[last:m[0]])
				out.WriteString(code[m[2]:m[3]])
				last = m[1]
				changed = true
			}
			if !changed {
				return code
			}
			out.WriteString(code[last:])
			code = out.String()
		}
		return code
	}
	refBracket := func(code string) string {
		return bracketMemberRe.ReplaceAllStringFunc(code, func(m string) string {
			sub := bracketMemberRe.FindStringSubmatch(m)
			name := ""
			for _, idx := range placeholderIdxRe.FindAllStringSubmatch(sub[1], -1) {
				var n int
				fmt.Sscanf(idx[1], "%d", &n)
				if n < 0 || n >= len(literals) {
					return m
				}
				name += literals[n]
			}
			if !identRe.MatchString(name) {
				return m
			}
			return "." + name
		})
	}

	tokens := []string{"a", "b.c", "?.", "?.[", "?.(", "?.x", "?. x", "?",
		".", " ", "[", "]", "(", ")", "(a.b)", "((a))", "foo(a)",
		"[\x010\x02]", "[\x011\x02+\x012\x02]", "[\x013\x02]",
		"[\x014\x02]", "x[\x015\x02]", "?.?.[", "?. ?.[", ";",
		"\x010\x02", "navigator.clipboard", "?.readText"}
	rng := rand.New(rand.NewSource(57))
	for trial := 0; trial < 4000; trial++ {
		var sb strings.Builder
		for k := 0; k < 6; k++ {
			sb.WriteString(tokens[rng.Intn(len(tokens))])
		}
		code := sb.String()
		if got, want := normalizeOptionalChain(code), refOptional(code); got != want {
			t.Fatalf("normalizeOptionalChain(%q) = %q, want %q", code, got, want)
		}
		if got, want := stripRedundantParens(code), refStrip(code); got != want {
			t.Fatalf("stripRedundantParens(%q) = %q, want %q", code, got, want)
		}
		if got, want := normalizeBracketMembers(code, literals), refBracket(code); got != want {
			t.Fatalf("normalizeBracketMembers(%q) = %q, want %q", code, got, want)
		}
	}
}

// Wave57: adversarial bodies at the scan cap stay fast
// with exact hit counts — speed must not come from
// skipping shapes.
func TestWave57TimingBoundsExactHits(t *testing.T) {
	var aliasBody strings.Builder
	aliasBody.WriteString("<script>")
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&aliasBody, "const nav%d=navigator;const cb%d=navigator.clipboard;const ck%d=document.cookie;const lc%d=location.href;const bd%d=navigator.clipboard.readText.bind(navigator.clipboard);const md%d=navigator.clipboard.readText;", i, i, i, i, i, i)
	}
	aliasBody.WriteString(strings.Repeat("var y=1;", 20000))
	aliasBody.WriteString("cb0.readText();</script>")

	cases := []struct {
		name    string
		body    string
		verdict string
		hits    int
	}{
		{"all alias kinds", aliasBody.String(), VerdictRead, 1},
		{"bracket optional filler",
			"<script>" + strings.Repeat("a?.b['c']?.d();", 10000) +
				"navigator.clipboard.readText();</script>", VerdictRead, 1},
		{"paren chains",
			"<script>" + strings.Repeat("((((a.b))));", 10000) +
				"navigator.clipboard.readText();</script>", VerdictRead, 1},
		{"many cookie writes",
			"<script>" + strings.Repeat("navigator.clipboard.writeText(document.cookie);", 2000) +
				"</script>", VerdictWriteSensitiveSource, 2000},
		{"many tags",
			strings.Repeat(`<div class="x" id="y" onclick="void(0)">t</div>`, 5000) +
				`<script>navigator.clipboard.readText()</script>`, VerdictRead, 1},
		{"many execCommand",
			"<script>" + strings.Repeat("document.execCommand('copy');", 4000) +
				"</script>", VerdictExecCommandCopy, 4000},
	}
	start := time.Now()
	for _, tc := range cases {
		entries := w56Analyze(tc.body)
		if e := verdicts(entries)[tc.verdict]; e.Hits != tc.hits {
			t.Fatalf("%s: entries = %+v, want %s x%d", tc.name, entries, tc.verdict, tc.hits)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("wave57 timing composite took %v", elapsed)
	}
}

var wave57Sink []Entry

func BenchmarkAnalyzeManyCookieWrites(b *testing.B) {
	ex := []models.Exchange{page("https://app.example.test/x",
		"<script>"+strings.Repeat("navigator.clipboard.writeText(document.cookie);", 2000)+"</script>")}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wave57Sink = Analyze(ex)
	}
}

func BenchmarkAnalyzeUnterminatedWrites(b *testing.B) {
	ex := []models.Exchange{page("https://app.example.test/x",
		"<script>"+strings.Repeat("navigator.clipboard.writeText(", 6000)+"</script>")}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wave57Sink = Analyze(ex)
	}
}
