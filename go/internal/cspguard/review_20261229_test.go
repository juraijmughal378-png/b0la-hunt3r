package cspguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a breakout element (<p>, <div>, <font
// color>) inside SVG/MathML pops foreign content, so a
// meta policy after it is a real HTML meta a browser
// honours; an integration point (foreignObject) likewise.
// A meta directly inside <svg> stays inert (wave 40).
func TestReview20261229BreakoutMetaJudged(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">`
	for _, body := range []string{
		`<svg><p>` + meta,
		`<math><div>` + meta,
		`<svg><font color="red">` + meta,
		`<svg><foreignObject>` + meta + `</foreignObject></svg>`,
		`<math><annotation-xml encoding="text/html">` + meta + `</annotation-xml></math>`,
	} {
		entries := Analyze([]models.Exchange{htmlPage(
			[]models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}, body)})
		if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
			t.Errorf("breakout/integration meta %q not judged: %+v", body, entries)
		}
	}
	// Controls: plain foreign meta and a breakout inside a
	// template stay inert; ordinary meta still judged.
	for _, body := range []string{
		`<svg>` + meta + `</svg>`,
		`<template><svg><p>` + meta + `</template>`,
		`<svg><font>` + meta + `</svg>`,
	} {
		entries := Analyze([]models.Exchange{htmlPage(
			[]models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Errorf("inert meta %q judged: %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{htmlPage(
		[]models.HeaderRecord{{Name: "content-type", Present: true, Value: "text/html"}}, meta)})
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Errorf("ordinary meta not judged: %+v", entries)
	}
}
