package pingguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AP second pass (2026-12-29): HTML tokenizer edges
// the regex attribute scan missed — bogus comments,
// attributes glued to the previous quoted value, and the
// attribute character-reference exception for legacy
// named references without a semicolon.
func TestLaneAP20261229bBogusCommentsInert(t *testing.T) {
	// <! …>, <? …> and <![CDATA[ … ]]> in HTML content
	// are bogus comments ending at the first >: a link
	// spelled inside one is comment text, not a link.
	for _, body := range []string{
		`<! <a href="/x" ping="http://analytics.example.test/p"> >`,
		`<? <a href="/x" ping="http://analytics.example.test/p"> ?>`,
		`<![CDATA[ <a href="/x" ping="http://analytics.example.test/p"> ]]>`,
		`</ x <a href="/x" ping="http://analytics.example.test/p">`,
	} {
		if got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)}); len(got) != 0 {
			t.Errorf("bogus-comment link flagged %q: %+v", body, got)
		}
	}
	// Script-data double escape: the link is script
	// text until the real </script>.
	if got := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<script><!--<script></script>`+
			`<a href="/x" ping="http://analytics.example.test/p">x</a>`+
			`--></script>`)}); len(got) != 0 {
		t.Errorf("double-escaped script link flagged: %+v", got)
	}
	// Positive controls: a doctype / bogus comment before
	// a real link does not swallow it.
	for _, body := range []string{
		`<!DOCTYPE html><a href="/x" ping="https://analytics.example.test/p">x</a>`,
		`<!bogus><a href="/x" ping="https://analytics.example.test/p">x</a>`,
		`<?php echo 1 ?><a href="/x" ping="https://analytics.example.test/p">x</a>`,
	} {
		got := Analyze([]models.Exchange{
			page("https://app.example.test/home", body)})
		if by := verdicts(got); by[VerdictCrossOriginPing].Hits != 1 {
			t.Errorf("real link after bogus comment missed %q: %+v", body, got)
		}
	}
}

func TestLaneAP20261229bGluedAndDuplicateAttrs(t *testing.T) {
	// Missing whitespace between attributes is a parse
	// error, but the glued attribute is still parsed:
	// href="/x"ping="…" carries a real ping.
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<a href="/x"ping="https://analytics.example.test/p">x</a>`)})
	if by := verdicts(got); by[VerdictCrossOriginPing].Hits != 1 {
		t.Errorf("glued ping missed: %+v", got)
	}
	// First duplicate wins, glued or not, in both orders.
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<a ping="https://app.example.test/t"ping="https://analytics.example.test/p">x</a>`)})
	if by := verdicts(got); by[VerdictSameOriginPing].Hits != 1 ||
		by[VerdictCrossOriginPing].Hits != 0 {
		t.Errorf("duplicate ping, first same-origin: %+v", got)
	}
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<a ping="https://analytics.example.test/p" ping="https://app.example.test/t">x</a>`)})
	if by := verdicts(got); by[VerdictCrossOriginPing].Hits != 1 ||
		by[VerdictSameOriginPing].Hits != 0 {
		t.Errorf("duplicate ping, first cross-origin: %+v", got)
	}
	// A glued duplicate base href: the first base wins.
	got = Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<base href="https://analytics.example.test/"href="https://app.example.test/">`+
			`<a href="/x" ping="/track">x</a>`)})
	if by := verdicts(got); by[VerdictCrossOriginPing].Hits != 1 {
		t.Errorf("glued duplicate base href: %+v", got)
	}
}

func TestLaneAP20261229bAttrEntityException(t *testing.T) {
	// In an attribute value a legacy named reference
	// without a semicolon followed by = or an
	// alphanumeric is literal text, not a reference:
	// ping="…?a=1&copy=2" keeps its query, and the
	// target stays the same-origin URL spelled.
	// (Judged via parseAttrs, the exact decode.)
	attrs := parseAttrs(` ping="https://app.example.test/t?a=1&copy=2&copyx"`)
	if attrs["ping"] != "https://app.example.test/t?a=1&copy=2&copyx" {
		t.Errorf("legacy entity in attribute decoded: %q", attrs["ping"])
	}
	// Controls: with a semicolon, or followed by other
	// punctuation, the reference does decode; numeric
	// references decode with or without a semicolon.
	attrs = parseAttrs(` ping="/t?a=1&copy;=2" title="a&copy b" data-x="&#47;t&#x2f"`)
	if attrs["ping"] != "/t?a=1©=2" || attrs["title"] != "a© b" ||
		attrs["data-x"] != "/t/" {
		t.Errorf("entity controls: %q", attrs)
	}
	// &Tab; separates ping targets once decoded.
	got := Analyze([]models.Exchange{page(
		"https://app.example.test/home",
		`<a href="/x" ping="https://app.example.test/t&Tab;https://analytics.example.test/p">x</a>`)})
	if by := verdicts(got); by[VerdictSameOriginPing].Hits != 1 ||
		by[VerdictCrossOriginPing].Hits != 1 {
		t.Errorf("Tab-separated ping targets: %+v", got)
	}
}
