package frameguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 second pass: in HTML content <?…>, <![CDATA[…]]> and
// </ …> are bogus comments ending at the first '>', so an iframe
// spelling inside one never becomes an element.
func TestReview20261228bBogusComments(t *testing.T) {
	ex := func(body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://a.test/dash", Status: 200, ResponseBody: body}
	}
	for _, body := range []string{
		`<?xml <iframe src="https://widget.test/x"></iframe> ?>`,
		`<![CDATA[<iframe src="https://widget.test/x">]]>`,
		`</ <iframe src="https://widget.test/x">>`,
		`<!bogus <iframe src="https://widget.test/x">>`,
	} {
		if entries := Analyze([]models.Exchange{ex(body)}); len(entries) != 0 {
			t.Errorf("bogus-comment iframe invented a frame %q: %+v", body, entries)
		}
	}
	// Controls: the same constructs closed before a real iframe
	// do not hide it.
	for _, body := range []string{
		`<?php echo 1; ?><iframe src="https://widget.test/x"></iframe>`,
		`<![CDATA[x]]><iframe src="https://widget.test/x"></iframe>`,
		`<!-- c --><iframe src="https://widget.test/x"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{ex(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginUnsandboxed {
			t.Errorf("real iframe after bogus comment lost %q: %+v", body, entries)
		}
	}
}

// 2026-12-28 second pass: the first <base> WITH an href sets the
// document base URL even when the href is empty/whitespace (it
// resolves to the page itself); a later base must not retarget.
func TestReview20261228bEmptyBaseHrefLocks(t *testing.T) {
	ex := func(body string) models.Exchange {
		return models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: "https://a.test/dash", Status: 200, ResponseBody: body}
	}
	for _, body := range []string{
		`<base href=""><base href="https://widget.test/"><iframe src="/embed"></iframe>`,
		`<base href="  "><base href="https://widget.test/"><iframe src="/embed"></iframe>`,
	} {
		entries := Analyze([]models.Exchange{ex(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictSameOrigin || entries[0].Loud {
			t.Errorf("empty first base href did not lock base %q: %+v", body, entries)
		}
	}
	// Controls: a base without href does not lock, and a first
	// cross-origin base still retargets.
	entries := Analyze([]models.Exchange{ex(
		`<base target="_blank"><base href="https://widget.test/"><iframe src="/embed"></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginUnsandboxed {
		t.Errorf("href-less base wrongly locked: %+v", entries)
	}
	entries = Analyze([]models.Exchange{ex(
		`<base href="https://widget.test/"><iframe src="/embed"></iframe>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginUnsandboxed {
		t.Errorf("cross-origin base lost: %+v", entries)
	}
}

// 2026-12-28 second pass: a hand-built Detail with an unknown
// verdict claimed same-origin framing and printed duplicate /
// impossible statuses.
func TestReview20261228bDetailUnknownVerdict(t *testing.T) {
	hand := Entry{Method: "GET", Template: "/dash", Verdict: "bogus_verdict",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200, 200, 99999, -1},
		Hosts: []string{"widget.test"}}
	d := hand.Detail()
	if strings.Contains(d, "same-origin") || strings.Contains(d, "99999") ||
		strings.Contains(d, "-1") || strings.Count(d, "200") != 1 {
		t.Errorf("hand-built detail misjudged/inflated: %q", d)
	}
	// Positive control: the genuine same-origin verdict still
	// renders its claim.
	hand.Verdict = VerdictSameOrigin
	hand.Statuses = []int{200}
	if !strings.Contains(hand.Detail(), "same-origin") {
		t.Errorf("genuine same-origin detail broken: %q", hand.Detail())
	}
}
