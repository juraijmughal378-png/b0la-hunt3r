package fetchguard

import (
	"bytes"
	"math/rand"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave55 (timing hardening): the fetch/shadow regexps
// that scanned every byte of a 256KiB body are replaced
// by candidate-driven manual parsers, the HTML-comment
// blanking no longer searches the whole remainder for a
// --!> terminator per comment (quadratic: 20k comments
// measured 410ms -> 3.0ms), hasMarkup is one pass
// instead of a lower-case copy plus 24 Contains scans,
// and the lexer chunks identifier/blank runs instead of
// allocating a string per character. Measured before/
// after (10x benchmarks, adversarial bodies at the scan
// cap): many credentialed fetch 62ms -> 8.5ms, 10k
// plain fetch 87ms -> 14ms, 4000 unterminated fetch
// 171ms -> 66ms, benign fetchx filler 86ms -> 2.8ms,
// 200KiB identifier 67ms -> 0.53ms, deep parens
// 3.6ms -> 0.12ms, nested spread 8.6ms -> 0.28ms.
// Differential tests pin the manual parsers against the
// original regexps, and the timing test asserts exact
// hit counts. The older 2s bounds (wave54) are
// tightened to 500ms on the same evidence (composite
// measures ~11ms).

var (
	refFetchRe     = regexp.MustCompile(`(?:(window|globalThis|self)\s*(?:(?:\?\.\s*|\.\s*)fetch|(?:\?\.)?\s*\[\s*\x01([0-9]+)\x02\s*\])|fetch)\s*(?:\?\.)?\s*\(`)
	refFetchCallRe = regexp.MustCompile(`fetch\s*(?:\?\.)?\s*\.\s*call\s*\(`)
)

func TestWave55FetchParsersMatchReferenceRegexps(t *testing.T) {
	prefixes := []string{"", "x", "x.", "api.", "(", ";", "myfetch", "$"}
	cores := []string{
		"fetch(", "fetch (", "fetch?.(", "fetchx(", "fetch . call(",
		"fetch.call(", "fetch?.call(", "fetch.callx(", "fetch.apply(",
		"window.fetch(", "window . fetch(", "window?.fetch(",
		"window?. fetch(", "window.fetch?.(", "self.fetch(",
		"globalThis.fetch(", "windowx.fetch(", "myself.fetch(",
		"window['fetch'](", "window[\x010\x02](", "window [\x010\x02] (",
		"window?.[\x010\x02](", "window?. [\x010\x02](",
		"window.[\x010\x02](", "window[\x01\x02](", "window[0](",
		"window.foo(", "window.fetchx(", "self?.fetch?.(",
	}
	suffixes := []string{"", "\x010\x02)", ")", ";fetch(", "fetch("}
	var codes []string
	for _, prefix := range prefixes {
		for _, core := range cores {
			for _, suffix := range suffixes {
				codes = append(codes, prefix+core+suffix)
			}
		}
	}
	for i, core := range cores {
		codes = append(codes, core+"\x010\x02);"+cores[(i+5)%len(cores)]+"\x010\x02)")
	}
	for _, code := range codes {
		var got []fetchMatch
		forEachFetchMatch(code, func(m fetchMatch) { got = append(got, m) })
		var want []fetchMatch
		for _, m := range refFetchRe.FindAllStringSubmatchIndex(code, -1) {
			fm := fetchMatch{start: m[0], end: m[1],
				placeholderStart: m[4], placeholderEnd: m[5]}
			if m[2] >= 0 {
				fm.qualifier = code[m[2]:m[3]]
			}
			want = append(want, fm)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("fetch matches on %q:\n got %+v\nwant %+v", code, got, want)
		}

		var gotCall [][2]int
		forEachFetchCallMatch(code, func(start, end int) {
			gotCall = append(gotCall, [2]int{start, end})
		})
		var wantCall [][2]int
		for _, m := range refFetchCallRe.FindAllStringIndex(code, -1) {
			wantCall = append(wantCall, [2]int{m[0], m[1]})
		}
		if !reflect.DeepEqual(gotCall, wantCall) {
			t.Fatalf("fetch.call matches on %q:\n got %v\nwant %v", code, gotCall, wantCall)
		}
	}
}

func TestWave55ShadowedNamesMatchReference(t *testing.T) {
	refs := map[string]*regexp.Regexp{}
	for _, name := range []string{"fetch", "window", "globalThis", "self"} {
		refs[name] = regexp.MustCompile(`(?:function|class|const|let|var)\s+` + name + `\b|\(\s*` + name + `\s*[,)]|` + name + `\s*=>|catch\s*\(\s*` + name + `\b|\{\s*` + name + `\s*[,}=:]`)
	}
	fragments := []string{
		"fetch(", "const fetch = 1;", "let fetch;", "var fetchx;",
		"function fetch(){}", "class fetch {}", "xfunction fetch(){}",
		"(fetch)", "(fetch, x)", "( fetch )", "fetch => 1", "fetch=>1",
		"fetchx => 1", "catch (fetch) {}", "catch(fetch){}",
		"catch (fetch, x) {}", "{fetch}", "{fetch: 1}", "{fetch = 1}",
		"{ fetch , x}", "const window = {};", "(window) => 1",
		"let self;", "var globalThis;", "{self: 1}", "window.fetch(",
		"const xfetch = 1;", "fetch = 1;", "obj.fetch(", "myfetch => 1",
		"function (fetch) {}", "const {fetch} = x;", "catch (e) { fetch(); }",
	}
	var codes []string
	for _, a := range fragments {
		codes = append(codes, a)
		for _, b := range fragments {
			codes = append(codes, a+" "+b)
		}
	}
	for _, code := range codes {
		got := shadowedNames(code)
		for name, re := range refs {
			if want := re.MatchString(code); got[name] != want {
				t.Fatalf("shadowedNames(%q)[%q] = %v, want %v", code, name, got[name], want)
			}
		}
	}
}

// referenceBlankHTMLComments is the pre-wave55 version
// with the unbounded --!> search, as differential oracle.
func referenceBlankHTMLComments(src string) string {
	b := []byte(src)
	for i := 0; i < len(b); {
		start := bytes.Index(b[i:], []byte("<!--"))
		if start < 0 {
			break
		}
		start += i
		rest := b[start+4:]
		stop := len(b)
		switch {
		case bytes.HasPrefix(rest, []byte(">")):
			stop = start + 5
		case bytes.HasPrefix(rest, []byte("->")):
			stop = start + 6
		default:
			end := bytes.Index(rest, []byte("-->"))
			if alt := bytes.Index(rest, []byte("--!>")); alt >= 0 && (end < 0 || alt < end) {
				end = alt
			}
			if end >= 0 {
				stop = start + 4 + end + 3
			}
		}
		for j := start; j < stop; j++ {
			if b[j] != '\n' {
				b[j] = ' '
			}
		}
		i = stop
	}
	return string(b)
}

func TestWave55BlankAndMarkupMatchReference(t *testing.T) {
	tokens := []string{"<!--", "-->", "--!>", "<!-->", "<!--->", "x",
		"\n", "fetch(", "<script", "<DIV", "<p>", "<p ", "<a ",
		"<!DOCTYPE", "<!--x-->", "plain", "<span", "<unknown",
		"a<b", "<template", "<plaintext"}
	rng := rand.New(rand.NewSource(55))
	refMarkup := func(body string) bool {
		lower := strings.ToLower(body)
		for _, tag := range []string{
			"<script", "<template", "<textarea", "<title", "<style",
			"<noscript", "<iframe", "<html", "<head", "<body", "<div",
			"<span", "<p>", "<p ", "<a ", "<button", "<form", "<input",
			"<svg", "<math", "<xmp", "<plaintext", "<!--", "<!doctype",
		} {
			if strings.Contains(lower, tag) {
				return true
			}
		}
		trimmed := strings.TrimSpace(strings.TrimPrefix(body, "\ufeff"))
		return strings.HasPrefix(trimmed, "<")
	}
	for trial := 0; trial < 4000; trial++ {
		var sb strings.Builder
		for k := 0; k < 6; k++ {
			sb.WriteString(tokens[rng.Intn(len(tokens))])
		}
		body := sb.String()
		if got, want := blankHTMLComments(body), referenceBlankHTMLComments(body); got != want {
			t.Fatalf("blankHTMLComments(%q) = %q, want %q", body, got, want)
		}
		if got, want := hasMarkup(body), refMarkup(body); got != want {
			t.Fatalf("hasMarkup(%q) = %v, want %v", body, got, want)
		}
	}
}

// Wave55: adversarial bodies at the scan cap stay fast
// with exact hit counts.
func TestWave55TimingBoundsExactHits(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		verdict string
		hits    int
	}{
		{"many credentialed",
			"<script>" + strings.Repeat(`fetch("https://api.other.example.test/x",{credentials:"include",mode:"cors"});`, 2500) + "</script>",
			VerdictCredentialedCrossOrigin, 2500},
		{"many plain",
			"<script>" + strings.Repeat(`fetch("/api");`, 10000) + "</script>",
			VerdictSameOrigin, 10000},
		{"unterminated options",
			"<script>" + strings.Repeat(`fetch("/api",{credentials:"include"`, 4000) + "</script>",
			VerdictSameOrigin, 4000},
		{"huge identifier",
			"<script>var " + strings.Repeat("x", 200000) + `; fetch("/api");</script>`,
			VerdictSameOrigin, 1},
		{"long literal",
			`<script>fetch("https://api.other.example.test/` + strings.Repeat("a", 100000) + `")</script>`,
			VerdictCrossOrigin, 1},
		{"many comments",
			"<script>" + strings.Repeat("<!--x-->", 20000) + `fetch("/api")</script>`,
			VerdictSameOrigin, 1},
	}
	start := time.Now()
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{wave54Page(tc.body)})
		found := false
		for _, e := range entries {
			if e.Verdict == tc.verdict {
				found = true
				if e.Hits != tc.hits {
					t.Fatalf("%s: hits = %d, want %d (%+v)", tc.name, e.Hits, tc.hits, entries)
				}
			}
		}
		if !found {
			t.Fatalf("%s: entries = %+v, want %s x%d", tc.name, entries, tc.verdict, tc.hits)
		}
	}
	// Benign fetch-lookalike filler stays quiet and fast.
	benign := Analyze([]models.Exchange{{
		Method: "GET", URL: "https://app.example.test/a", Status: 200,
		IdentityLabel:   "alice",
		ResponseBody:    strings.Repeat("var fetchx = 1; ", 10000),
		ResponseHeaders: []models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/javascript"}},
	}})
	if len(benign) != 0 {
		t.Fatalf("benign entries = %+v", benign)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("wave55 timing composite took %v", elapsed)
	}
}

var wave55Sink []Entry

func BenchmarkAnalyzeManyFetch(b *testing.B) {
	ex := []models.Exchange{wave54Page(
		"<script>" + strings.Repeat(`fetch("https://api.other.example.test/x",{credentials:"include",mode:"cors"});`, 2500) + "</script>")}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wave55Sink = Analyze(ex)
	}
}

func BenchmarkAnalyzeManyComments(b *testing.B) {
	ex := []models.Exchange{wave54Page(
		"<script>" + strings.Repeat("<!--x-->", 20000) + `fetch("/api")</script>`)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		wave55Sink = Analyze(ex)
	}
}
