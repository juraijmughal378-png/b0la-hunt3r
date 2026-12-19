package domsink

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: identity/method/template leakage
// and splitting, logical-assignment sinks, document.cookie
// source, HTML comment/foreign-attribute shapes, and JS
// HTML-like comments.

func h19mk(id, method, rawurl, body string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method, Status: 200,
		URL: rawurl, ResponseBody: body}
}

func TestH19IdentityLeakageSplitting(t *testing.T) {
	body := `<script>eval(x);</script>`
	secret := "sk-live-abcdefgh12345678"
	entries := Analyze([]models.Exchange{
		h19mk("alice", "GET", "https://h.test/a", body),
		h19mk("Ａlice", "GET", "https://h.test/a", body),
		h19mk("аlice", "GET", "https://h.test/a", body),
		h19mk("alice\u202e", "GET", "https://h.test/a", body),
		h19mk("alice\u00ad", "GET", "https://h.test/a", body),
		h19mk(secret, "GET", "https://h.test/a", body),
		h19mk("alice:"+secret, "GET", "https://h.test/a", body),
		h19mk("alice@example.test", "GET", "https://h.test/a", body),
		h19mk(strings.Repeat("a", 500), "GET", "https://h.test/a", body),
	})
	if len(entries) != 1 || entries[0].Hits != 9 {
		t.Fatalf("entries = %+v", entries)
	}
	ids := entries[0].Identities
	// alice spellings aggregate; secret/email/long labels
	// render redacted/capped and stay distinct.
	if len(ids) != 5 {
		t.Fatalf("identities = %q", ids)
	}
	detail := entries[0].Detail()
	for _, leak := range []string{secret, "alice@example.test", "\u202e", strings.Repeat("a", 200)} {
		if strings.Contains(detail, leak) || strings.Contains(strings.Join(ids, ","), leak) {
			t.Fatalf("identity leak %q in %q", leak, detail)
		}
	}
	// Hand-built Detail must not print secrets either.
	hand := Entry{Method: "Bearer " + secret, Template: "/password=hunter2secretvalue",
		Verdict: VerdictEvalFamily, Identities: []string{secret},
		Sinks: []string{"eval"}, Hits: 1, Statuses: []int{200}}
	if d := hand.Detail(); strings.Contains(d, secret) ||
		strings.Contains(d, "hunter2secretvalue") {
		t.Fatalf("hand-built Detail leak: %q", d)
	}
}

func TestH19MethodLeakageSplitting(t *testing.T) {
	body := `<script>eval(x);</script>`
	secret := "sk-live-abcdefgh12345678"
	entries := Analyze([]models.Exchange{
		h19mk("alice", "GET", "https://h.test/a", body),
		h19mk("alice", "ＧＥＴ", "https://h.test/a", body),
		h19mk("alice", "G\u200bET", "https://h.test/a", body),
		h19mk("alice", "Bearer "+secret, "https://h.test/a", body),
		h19mk("alice", strings.Repeat("M", 500), "https://h.test/a", body),
	})
	var get *Entry
	for i := range entries {
		if strings.Contains(entries[i].Detail(), secret) ||
			strings.Contains(entries[i].Method, strings.Repeat("M", 100)) {
			t.Fatalf("method leak: %+v", entries[i])
		}
		if entries[i].Method == "GET" {
			get = &entries[i]
		}
	}
	if get == nil || get.Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	// Real long methods stay readable and distinct.
	e := Analyze([]models.Exchange{h19mk("alice", "PROPFIND", "https://h.test/a", body)})
	if len(e) != 1 || e[0].Method != "PROPFIND" {
		t.Fatalf("PROPFIND entries = %+v", e)
	}
}

func TestH19TemplateLeakage(t *testing.T) {
	body := `<script>eval(x);</script>`
	for rawurl, banned := range map[string]string{
		"https://h.test/password=hunter2secretvalue":     "hunter2secretvalue",
		"https://h.test/user:hunter2secretvalue":         "hunter2secretvalue",
		"https://h.test/pro\u202ejects":                  "\u202e",
		"https://h.test/" + strings.Repeat("wordy", 100): strings.Repeat("wordy", 40),
	} {
		entries := Analyze([]models.Exchange{h19mk("alice", "GET", rawurl, body)})
		if len(entries) != 1 || strings.Contains(entries[0].Template, banned) ||
			strings.Contains(entries[0].Detail(), banned) {
			t.Fatalf("url %q entries = %+v", rawurl, entries)
		}
	}
	// Ordinary structure survives.
	entries := Analyze([]models.Exchange{
		h19mk("alice", "GET", "https://h.test/en:us/password-reset", body)})
	if len(entries) != 1 || entries[0].Template != "/en:us/password-reset" {
		t.Fatalf("benign template = %+v", entries)
	}
}

func TestH19LogicalAssignmentAndCookieSource(t *testing.T) {
	loud := []string{
		`<script>el.innerHTML ??= location.hash;</script>`,
		`<script>el.outerHTML ||= location.search;</script>`,
		`<script>el.innerHTML &&= document.cookie;</script>`,
		`<script>el.innerHTML = document.cookie;</script>`,
	}
	for _, body := range loud {
		found := false
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			found = found || e.Verdict == VerdictSourceAndSink
		}
		if !found {
			t.Fatalf("body %q: want source_and_sink", body)
		}
	}
	// Comparisons and logical reads stay quiet.
	for _, body := range []string{
		`<script>if (el.innerHTML == location.hash) {}</script>`,
		`<script>var x = el.innerHTML ?? location.hash;</script>`,
		`<script>var x = el.innerHTML || location.hash;</script>`,
	} {
		if e := Analyze([]models.Exchange{page(body)}); len(e) != 0 {
			t.Fatalf("body %q flagged: %+v", body, e)
		}
	}
}

func TestH19HTMLShapes(t *testing.T) {
	loud := map[string]string{
		"xlink href":  `<svg><a xlink:href="javascript:evil()"><text>x</text></a></svg>`,
		"abrupt cmt":  `<!--><script>eval(x);</script>`,
		"abrupt cmt2": `<!---><script>eval(x);</script>`,
		"bang cmt":    `<!-- x --!><script>eval(x);</script>`,
		"dotted I":    "<p>İstanbul</p><script>eval(x);</script>",
		"kelvin":      "<p>\u212a</p><script>eval(x);</script>",
	}
	for name, body := range loud {
		found := false
		for _, e := range Analyze([]models.Exchange{page(body)}) {
			found = found || e.Loud
		}
		if !found {
			t.Fatalf("%s missed: %q", name, body)
		}
	}
	// Real comments/templates stay inert.
	for _, body := range []string{
		`<!-- <script>eval(x);</script> -->`,
		`<template><script>eval(x);</script></template>`,
		`<svg><a xlink:href="https://example.test/"><text>x</text></a></svg>`,
	} {
		if e := Analyze([]models.Exchange{page(body)}); len(e) != 0 {
			t.Fatalf("inert body %q flagged: %+v", body, e)
		}
	}
}

func TestH19JSHTMLLikeComments(t *testing.T) {
	quiet := []string{
		"<script><!-- eval(x)\nvar a = 1;</script>",
		"<script>var a = 1;\n--> eval(x)\nvar b = 2;</script>",
		"<script>var a = 1;\n  --> eval(x)\nvar b = 2;</script>",
	}
	for _, body := range quiet {
		if e := Analyze([]models.Exchange{page(body)}); len(e) != 0 {
			t.Fatalf("HTML-like comment body %q flagged: %+v", body, e)
		}
	}
	// Decrement-then-greater is real code, not a comment.
	loud := "<script>var a = x-- > 0;\neval(y);</script>"
	entries := Analyze([]models.Exchange{page(loud)})
	if len(entries) != 1 || entries[0].Verdict != VerdictEvalFamily {
		t.Fatalf("decrement entries = %+v", entries)
	}
}
