package speculationguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave20BDRules(urls string) string {
	return `<script type="speculationrules">{"prerender":[{"urls":[` + urls + `]}]}</script>`
}

// Wave 20BD: a <base href> before the script retargets
// relative speculation targets; judged against the page
// alone they looked same-origin.
func TestWave20BDBaseHrefRetargets(t *testing.T) {
	entries := Analyze([]models.Exchange{page("https://app.example.test/home",
		`<base href="http://evil.example.test/">`+wave20BDRules(`"/next","also"`))})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget ||
		!entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("base-http entries = %+v, want loud http x2", entries)
	}

	entries = Analyze([]models.Exchange{page("https://app.example.test/home",
		`<base href="https://evil.example.test/">`+wave20BDRules(`"next"`))})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginPrerender ||
		!entries[0].Loud {
		t.Fatalf("base-cross entries = %+v, want loud cross-origin prerender", entries)
	}

	// Protocol-relative targets inherit the base scheme.
	entries = Analyze([]models.Exchange{page("https://app.example.test/home",
		`<base href="http://app.example.test/">`+wave20BDRules(`"//cdn.example.test/x"`))})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget {
		t.Fatalf("base protocol-relative entries = %+v, want http target", entries)
	}

	// A base after the script, a second base, and an
	// invalid/non-http base do not retarget.
	for label, body := range map[string]string{
		"base after":   wave20BDRules(`"/next"`) + `<base href="http://evil.example.test/">`,
		"second base":  `<base href="/local/"><base href="http://evil.example.test/">` + wave20BDRules(`"/next"`),
		"data base":    `<base href="data:text/html,x">` + wave20BDRules(`"/next"`),
		"same-origin":  `<base href="https://app.example.test/sub/">` + wave20BDRules(`"next"`),
		"base in tmpl": `<template><base href="http://evil.example.test/"></template>` + wave20BDRules(`"/next"`),
	} {
		entries = Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginTarget ||
			entries[0].Loud {
			t.Errorf("%s entries = %+v, want quiet same-origin", label, entries)
		}
	}
}

// Wave 20BD: speculation-rules scripts inside HTML
// integration points or after a breakout element are
// real HTML scripts; plain foreign content stays inert.
func TestWave20BDIntegrationPointsAndBreakout(t *testing.T) {
	rules := wave20BDRules(`"http://evil.example.test/"`)
	for label, body := range map[string]string{
		"foreignObject":  `<svg><foreignObject>` + rules + `</foreignObject></svg>`,
		"svg desc":       `<svg><desc>` + rules + `</desc></svg>`,
		"annotation-xml": `<math><annotation-xml encoding="text/html">` + rules + `</annotation-xml></math>`,
		"math mtext":     `<math><mtext>` + rules + `</mtext></math>`,
		"breakout p":     `<svg><p>` + rules + `</svg>`,
		"breakout div":   `<math><div>` + rules + `</math>`,
		"font breakout":  `<svg><font color="red">` + rules + `</svg>`,
		"nested svg out": `<svg><foreignObject><svg><circle/></svg>` + rules + `</foreignObject></svg>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget ||
			!entries[0].Loud {
			t.Errorf("%s entries = %+v, want loud http target", label, entries)
		}
	}
	for label, body := range map[string]string{
		"svg script":       `<svg>` + rules + `</svg>`,
		"math script":      `<math>` + rules + `</math>`,
		"annotation other": `<math><annotation-xml encoding="application/mathml+xml">` + rules + `</annotation-xml></math>`,
		"font plain":       `<svg><font>` + rules + `</svg>`,
		"closed integ":     `<svg><foreignObject></foreignObject>` + rules + `</svg>`,
		"nested svg in":    `<svg><foreignObject><svg>` + rules + `</svg></foreignObject></svg>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 0 {
			t.Errorf("%s entries = %+v, want none (inert)", label, entries)
		}
	}
}

// Wave 20BD: a rules script carrying src/fetch attributes
// is not processed; target_hint must be a browsing-context
// name/keyword and form_submission a boolean, or the rule
// is discarded as malformed instead of judged loud.
func TestWave20BDSrcAttrsAndRuleExtras(t *testing.T) {
	for label, body := range map[string]string{
		"src":         `<script type="speculationrules" src="/rules.json">{"prerender":[{"urls":["http://evil.example.test/"]}]}</script>`,
		"async":       `<script type="speculationrules" async>{"prerender":[{"urls":["http://evil.example.test/"]}]}</script>`,
		"crossorigin": `<script type="speculationrules" crossorigin>{"prerender":[{"urls":["http://evil.example.test/"]}]}</script>`,
	} {
		if entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)}); len(entries) != 0 {
			t.Errorf("%s entries = %+v, want none", label, entries)
		}
	}
	for label, rule := range map[string]string{
		"target_hint number":  `{"urls":["http://evil.example.test/"],"target_hint":3}`,
		"target_hint empty":   `{"urls":["http://evil.example.test/"],"target_hint":""}`,
		"target_hint keyword": `{"urls":["http://evil.example.test/"],"target_hint":"_banana"}`,
		"form_submission str": `{"urls":["http://evil.example.test/"],"form_submission":"yes"}`,
	} {
		body := `<script type="speculationrules">{"prerender":[` + rule + `]}</script>`
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMalformed || entries[0].Loud {
			t.Errorf("%s entries = %+v, want quiet malformed", label, entries)
		}
	}
	for label, rule := range map[string]string{
		"target_hint blank": `{"urls":["http://evil.example.test/"],"target_hint":"_blank"}`,
		"target_hint name":  `{"urls":["http://evil.example.test/"],"target_hint":"banana"}`,
		"form_submission":   `{"urls":["http://evil.example.test/"],"form_submission":true}`,
	} {
		body := `<script type="speculationrules">{"prerender":[` + rule + `]}</script>`
		entries := Analyze([]models.Exchange{page("https://app.example.test/home", body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictHTTPTarget || !entries[0].Loud {
			t.Errorf("%s entries = %+v, want loud http target", label, entries)
		}
	}
}
