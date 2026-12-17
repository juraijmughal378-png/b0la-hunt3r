package documentdomain

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 39: only executable JS is scanned (the
// shared lex.go surface), qualified spellings count,
// lookalike objects stay quiet, compound assignment is
// assignment, and identity/method padding cannot split
// aggregation or inject detail lines.

func TestWave39NonExecutableShapesQuiet(t *testing.T) {
	assign := `document.domain = "example.test";`
	for name, body := range map[string]string{
		"js comment":    `<script>// ` + assign + "\n</script>",
		"block comment": `<script>/* ` + assign + ` */</script>`,
		"string":        `<script>var s = "` + assign + `";</script>`,
		"template text": "<script>var s = `" + assign + "`;</script>",
		"regex":         `<script>var r = /document\.domain = "x"/;</script>`,
		"prose":         `<p>` + assign + `</p>`,
		"json script":   `<script type="application/json">{"x":"` + assign + `"}</script>`,
		"text script":   `<script type="text/plain">` + assign + `</script>`,
		"src script":    `<script src="/app.js">` + assign + `</script>`,
		"template":      `<template><script>` + assign + `</script></template>`,
		"textarea":      `<textarea><script>` + assign + `</script></textarea>`,
		"html comment":  `<!-- <script>` + assign + `</script> -->`,
		"quoted attr":   `<div title="<script>` + assign + `</script>">x</div>`,
		"lookalike obj": `<script>config.document.domain = "example.test";</script>`,
		"nested obj":    `<script>a.b.document.domain = "example.test";</script>`,
		"data handler":  `<div onbanana="` + assign + `">x</div>`,
	} {
		if entries := hardAnalyze(body); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", name, entries)
		}
	}
}

func TestWave39ExecutableSpellingsFlag(t *testing.T) {
	for name, body := range map[string]string{
		"window":          `<script>window.document.domain = "example.test";</script>`,
		"globalThis":      `<script>globalThis.document.domain = "example.test";</script>`,
		"top":             `<script>top.document.domain = "example.test";</script>`,
		"frames index":    `<script>frames[0].document.domain = "example.test";</script>`,
		"bracket concat":  `<script>document['dom' + 'ain'] = "example.test";</script>`,
		"bracket comment": `<script>document[ /*x*/ 'domain' ] = "example.test";</script>`,
		"window bracket":  `<script>window['document'].domain = "example.test";</script>`,
		"handler":         `<button onclick="document.domain = 'example.test'">x</button>`,
		"interp":          "<script>var s = `${document.domain = 'example.test'}`;</script>",
		"nbsp tokens":     "<script>document\u00a0.\u00a0domain\u00a0=\u00a0\"example.test\";</script>",
		"module":          `<script type="module">document.domain = "example.test";</script>`,
		"bare js":         `document.domain = "example.test";`,
	} {
		entries := hardAnalyze(body)
		e, ok := verdicts(entries)[VerdictAssignment]
		if !ok || !e.Loud || len(e.Shapes) != 1 || e.Shapes[0] != "assignment:literal" {
			t.Fatalf("%s entries = %+v", name, entries)
		}
		if strings.Contains(e.Detail(), "example.test") {
			t.Fatalf("%s detail leaks value: %s", name, e.Detail())
		}
	}
	// Optional-chained read is a quiet read.
	entries := hardAnalyze(`<script>var d = document?.domain;</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Loud {
		t.Fatalf("optional read entries = %+v", entries)
	}
}

func TestWave39CompoundAssignments(t *testing.T) {
	for _, op := range []string{"-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "^=", "|="} {
		entries := hardAnalyze(`<script>document.domain ` + op + ` suffix;</script>`)
		if e, ok := verdicts(entries)[VerdictAssignment]; !ok || !e.Loud {
			t.Fatalf("op %s entries = %+v", op, entries)
		}
	}
	// Comparisons and arrows stay quiet reads.
	for _, body := range []string{
		`<script>if (document.domain === "app.example.test") {}</script>`,
		`<script>var f = () => document.domain;</script>`,
	} {
		entries := hardAnalyze(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictRead || entries[0].Loud {
			t.Fatalf("%s entries = %+v", body, entries)
		}
	}
}

func TestWave39IdentityMethodPadding(t *testing.T) {
	body := `<script>document.domain = "example.test";</script>`
	mk := func(id, method string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
			URL: "https://app.example.test/dashboard", ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk(" alice ", " get "), mk("alice\nFAKE", "G\x00ET"), mk("alice", "GET"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 || entries[0].Method != "GET" ||
		strings.Contains(entries[0].Detail(), "\n") {
		t.Fatalf("entries = %+v", entries)
	}
	again := Analyze([]models.Exchange{
		mk("alice", "GET"), mk(" alice ", " get "), mk("alice\nFAKE", "G\x00ET"),
	})
	if !reflect.DeepEqual(entries, again) {
		t.Fatalf("non-deterministic: %+v vs %+v", entries, again)
	}
}

func TestWave39EmptyMalformedHuge(t *testing.T) {
	for _, body := range []string{"", "<script>", "<script>document.",
		"\x00\xff<script>document.domain", strings.Repeat("document ", 30000)} {
		_ = hardAnalyze(body)
	}
	body := "<script>" + strings.Repeat("x();", 25000) +
		`document.domain = "secret.example.test";</script>`
	entries := hardAnalyze(body)
	if e, ok := verdicts(entries)[VerdictAssignment]; !ok ||
		strings.Contains(e.Detail(), "secret") {
		t.Fatalf("huge entries = %+v", entries)
	}
}
