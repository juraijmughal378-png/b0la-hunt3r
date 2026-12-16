package speculationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

const hardRules = `{"prerender":[{"urls":["https://partner.example.test/x"]}]}`

// A speculation script quoted in a comment, template,
// textarea or another script's string never runs.
// Attribute parsing is exact: title lookalikes and a
// duplicate type (first wins) do not manufacture rules,
// while entity-encoded type values and a quoted ">"
// before the type still count. NBSP is not stripped
// from the type string.
func TestHardeningInertAndAttrParsing(t *testing.T) {
	inert := []string{
		`<!-- <script type="speculationrules">` + hardRules + `</script> -->`,
		`<template><script type="speculationrules">` + hardRules + `</script></template>`,
		`<textarea><script type="speculationrules">` + hardRules + `</script></textarea>`,
		`<script>var s = "<script type='speculationrules'>` + hardRules + `</` + `script>";</script>`,
		`<script title="x type=speculationrules" type="text/plain">` + hardRules + `</script>`,
		`<script type="text/plain" type="speculationrules">` + hardRules + `</script>`,
		"<script type=\"\u00a0speculationrules\">" + hardRules + `</script>`,
		`<script data-type="speculationrules">` + hardRules + `</script>`,
	}
	for _, body := range inert {
		if entries := hardAnalyze("https://app.example.test/home", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	live := []string{
		`<script type="speculation&#114;ules">` + hardRules + `</script>`,
		`<script title="a>b" type="speculationrules">` + hardRules + `</script>`,
		`<script/type="speculationrules">` + hardRules + `</script>`,
		`<script type="speculationrules" type="text/plain">` + hardRules + `</script>`,
	}
	for _, body := range live {
		entries := hardAnalyze("https://app.example.test/home", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender || !entries[0].Loud {
			t.Fatalf("%q: entries = %+v, want loud cross-origin prerender", body, entries)
		}
	}
}

// Rule parsing is strict and per-rule (HTML Standard
// 7.6.1.2): an invalid source/eagerness/unknown key or a
// conflicting urls+where discards that rule as malformed
// without discarding its siblings; document source is
// inferred from "where"; a non-string URL discards its
// whole rule.
func TestHardeningStrictRuleParsing(t *testing.T) {
	invalid := []string{
		`{"prerender":[{"source":"banana","urls":["http://evil.example.test/"]}]}`,
		`{"prerender":[{"source":" Document ","urls":["http://evil.example.test/"]}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"eagerness":"IMMEDIATE"}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"eagerness":"whenever"}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"eagerness":3}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"surprise":true}]}`,
		`{"prerender":[{"source":"list","urls":["http://evil.example.test/"],"where":{"selector_matches":"a"}}]}`,
		`{"prerender":[{"source":"document","urls":["http://evil.example.test/"]}]}`,
		`{"prerender":[{"urls":"http://evil.example.test/"}]}`,
		`{"prerender":["http://evil.example.test/"]}`,
		`{"prerender":[{"urls":[42,"http://evil.example.test/"]}]}`,
	}
	for _, rules := range invalid {
		entries := hardAnalyze("https://app.example.test/home",
			`<script type="speculationrules">`+rules+`</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictMalformed || entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want one quiet malformed", rules, entries)
		}
	}
	// A malformed sibling list does not discard the other
	// action, and an invalid rule does not discard a valid
	// sibling rule.
	entries := hardAnalyze("https://app.example.test/home",
		`<script type="speculationrules">{"prerender":{"urls":["http://evil.example.test/"]},`+
			`"prefetch":[{"urls":["http://cdn.example.test/x"]}]}</script>`)
	if e := verdicts(entries)[VerdictHTTPTarget]; !e.Loud || e.Hits != 1 {
		t.Fatalf("sibling entries = %+v, want loud http prefetch", entries)
	}
	entries = hardAnalyze("https://app.example.test/home",
		`<script type="speculationrules">{"prerender":[`+
			`{"source":"banana","urls":["/x"]},{"urls":["https://partner.example.test/y"]}]}</script>`)
	by := verdicts(entries)
	if by[VerdictMalformed].Hits != 1 || by[VerdictCrossOriginPrerender].Hits != 1 {
		t.Fatalf("entries = %+v, want malformed + loud prerender", entries)
	}
	// Document source inferred from "where", and an
	// explicit document rule with no predicate matches
	// all links.
	for _, rules := range []string{
		`{"prerender":[{"where":{"selector_matches":"a.next"}}]}`,
		`{"prerender":[{"source":"document"}]}`,
	} {
		entries := hardAnalyze("https://app.example.test/home",
			`<script type="speculationrules">`+rules+`</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictDocumentRules {
			t.Fatalf("%s: entries = %+v, want document rules", rules, entries)
		}
	}
}

// Browser URL cleanup and origin folding apply to rule
// targets exactly as to navigations.
func TestHardeningURLCleanupAndOriginFolding(t *testing.T) {
	cross := []string{
		`https:\\partner.example.test/x`,
		`\\partner.example.test/x`,
		"https://partner.example.test:8443/x",
	}
	for _, target := range cross {
		rules := `{"prerender":[{"urls":["` + strings.ReplaceAll(target, `\`, `\\`) + `"]}]}`
		entries := hardAnalyze("https://app.example.test/home",
			`<script type="speculationrules">`+rules+`</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender {
			t.Fatalf("target %q: entries = %+v, want loud cross prerender", target, entries)
		}
	}
	same := []struct{ pageURL, target string }{
		{"https://app.example.test/home", "https://app.example.test:0443/next"},
		{"https://app.example.test/home", "https://APP.example.test./next"},
		{"https://127.0.0.1/home", "https://127.1/next"},
	}
	for _, tc := range same {
		rules := `{"prerender":[{"urls":["` + tc.target + `"]}]}`
		entries := hardAnalyze(tc.pageURL,
			`<script type="speculationrules">`+rules+`</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget || entries[0].Loud {
			t.Fatalf("target %q: entries = %+v, want quiet same-origin", tc.target, entries)
		}
	}
}

// A huge URL list aggregates exact hits; selectors and
// hosts never leak into shapes or details.
func TestHardeningHuge(t *testing.T) {
	var b strings.Builder
	b.WriteString(`<script type="speculationrules">{"prefetch":[{"urls":[`)
	for i := 0; i < 2000; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`"https://cdn.example.test/p"`)
	}
	b.WriteString(`]}]}</script>`)
	entries := hardAnalyze("https://app.example.test/home", b.String())
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrefetch || entries[0].Hits != 2000 {
		t.Fatalf("entries = %+v, want 2000 cross-origin prefetch hits", entries)
	}
	if strings.Contains(entries[0].Detail(), "cdn.example") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

// Optional-field and predicate validation follow the
// same conservative parsing: invalid values discard the
// rule, valid document predicates and extras count.
func TestHardeningRuleExtrasAndPredicates(t *testing.T) {
	invalid := []string{
		`{"prerender":[{"urls":["http://evil.example.test/"],"referrer_policy":"banana"}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"tag":3}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"requires":["banana"]}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"expects_no_vary_search":3}]}`,
		`{"prerender":[{"urls":["http://evil.example.test/"],"relative_to":"banana"}]}`,
		`{"prerender":[{"where":{}}]}`,
		`{"prerender":[{"where":{"and":"a"}}]}`,
		`{"prerender":[{"where":{"selector_matches":""}}]}`,
		`{"prerender":[{"where":{"banana":"a"}}]}`,
		`{"prerender":[{"where":{"and":[{"selector_matches":"a"}],"or":[]}}]}`,
		`{"prerender":[{}]}`,
	}
	for _, rules := range invalid {
		entries := hardAnalyze("https://app.example.test/home",
			`<script type="speculationrules">`+rules+`</script>`)
		if len(entries) != 1 || entries[0].Verdict != VerdictMalformed || entries[0].Loud {
			t.Fatalf("%s: entries = %+v, want one quiet malformed", rules, entries)
		}
	}
	valid := []string{
		`{"prerender":[{"where":{"and":[{"selector_matches":"a.next"},{"not":{"href_matches":"/logout"}}]},"eagerness":"moderate"}]}`,
		`{"prefetch":[{"urls":["/next"],"referrer_policy":"same-origin","tag":"t1","requires":["anonymous-client-ip-when-cross-origin"]}]}`,
	}
	for _, rules := range valid {
		entries := hardAnalyze("https://app.example.test/home",
			`<script type="speculationrules">`+rules+`</script>`)
		if len(entries) != 1 || entries[0].Loud ||
			entries[0].Verdict == VerdictMalformed {
			t.Fatalf("%s: entries = %+v, want one quiet valid entry", rules, entries)
		}
	}
}
