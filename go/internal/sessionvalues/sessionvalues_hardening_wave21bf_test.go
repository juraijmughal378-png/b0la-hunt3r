package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening extra wave 21 BF (2026-12-20): zero-value
// store panic, abrupt/incorrect comment closings hiding
// the real field, svg/math foreign-content inputs
// poisoning the store, variation-selector values, and a
// fullwidth secret-shaped host leaking via the source
// endpoint.

// A store declared without the constructor must still
// work: Observe wrote into a nil map and panicked.
func TestWave21BFZeroValueStoreUsable(t *testing.T) {
	var store SessionValueStore
	learned := store.Observe(getExchange(`{"csrf_token":"tok-1"}`))
	if len(learned) != 1 || store.ValueOf("csrf_token") != "tok-1" ||
		!store.Has("csrf_token") || len(store.All()) != 1 {
		t.Fatalf("zero-value store learned %+v, all %+v", learned, store.All())
	}
	store.Observe(getExchange(`{"csrf_token":"tok-2"}`))
	if got := store.ValueOf("csrf_token"); got != "tok-2" {
		t.Fatalf("rotation on zero-value store = %q, want tok-2", got)
	}
}

// <!--> and <!---> are complete (abruptly closed)
// comments and --!> incorrectly closes one: the real
// field after them is live markup, not comment text.
// An ordinary comment still hides its content.
func TestWave21BFAbruptCommentClosings(t *testing.T) {
	for _, body := range []string{
		`<!--><input name="csrf_token" value="live-1">`,
		`<!---><input name="csrf_token" value="live-2">`,
		`<!-- note --!><input name="csrf_token" value="live-3">`,
	} {
		got := hard13Observe(body)
		if len(got) != 1 || !strings.HasPrefix(got[0].Value, "live-") {
			t.Fatalf("body %q learned %+v, want the live field", body, got)
		}
	}
	if got := hard13Observe(
		`<!-- <input name="csrf_token" value="planted"> -->`); len(got) != 0 {
		t.Fatalf("ordinary comment taught %+v", got)
	}
}

// An <input> inside svg/math foreign content is an
// unknown element there, not a form field: it must not
// overwrite the real token. A <meta> is a breakout
// element (HTML again), an input at a foreignObject
// integration point is real, and markup after a
// self-closed or closed svg is HTML again.
func TestWave21BFForeignContentInputsInert(t *testing.T) {
	for _, body := range []string{
		`<input name="csrf_token" value="real">` +
			`<svg><input name="csrf_token" value="planted"></svg>`,
		`<input name="csrf_token" value="real">` +
			`<math><input name="csrf_token" value="planted"></math>`,
		`<svg><desc><input name="csrf_token" value="desc-real"></desc></svg>`,
	} {
		got := hard13Observe(body)
		if len(got) != 1 || got[0].Value == "planted" {
			t.Fatalf("body %q learned %+v", body, got)
		}
	}
	cases := map[string]string{
		`<svg><meta name="csrf-token" content="meta-breakout"></svg>`: "meta-breakout",
		`<svg><foreignObject><input name="csrf_token" value="fo-real">` +
			`</foreignObject></svg>`: "fo-real",
		`<svg/><input name="csrf_token" value="after-selfclose">`:  "after-selfclose",
		`<svg></svg><input name="csrf_token" value="after-close">`: "after-close",
		`<template><plaintext></template>` +
			`<input name="csrf_token" value="after-template">`: "after-template",
		`<math><annotation-xml encoding="text/html">` +
			`<input name="csrf_token" value="axml-real">` +
			`</annotation-xml></math>`: "axml-real",
	}
	for body, want := range cases {
		got := hard13Observe(body)
		if len(got) != 1 || got[0].Value != want {
			t.Fatalf("body %q learned %+v, want %q", body, got, want)
		}
	}
}

// Variation selectors are invisible format characters
// (versiondrift's isFormatRune class): a value carrying
// one is not a token and must not overwrite a real one.
func TestWave21BFVariationSelectorValueNotLearned(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"csrf_token":"good-token"}`))
	for _, body := range []string{
		"{\"csrf_token\":\"abc\ufe0fdef\"}",
		"{\"csrf_token\":\"abc\U000e0100def\"}",
	} {
		if learned := store.Observe(getExchange(body)); len(learned) != 0 {
			t.Fatalf("body %q learned %+v", body, learned)
		}
	}
	if got := store.ValueOf("csrf_token"); got != "good-token" {
		t.Fatalf("value = %q, want good-token", got)
	}
}

// A secret-shaped host spelled in fullwidth letters is
// still the secret once rendered: the source endpoint
// must fold the spelling before judging the label.
func TestWave21BFFullwidthSecretHostRedacted(t *testing.T) {
	store := NewSessionValueStore()
	learned := store.Observe(models.Exchange{
		Method: "GET", Status: 200,
		URL:          "https://ｓｋ-ｌｉｖｅ-SECRETVALUE123.example.test/form",
		ResponseBody: `{"csrf_token":"abc123"}`,
	})
	if len(learned) != 1 {
		t.Fatalf("learned %+v", learned)
	}
	src := learned[0].SourceEndpoint
	if strings.Contains(src, "SECRETVALUE123") ||
		strings.Contains(strings.ToLower(src), "sk-live") {
		t.Fatalf("source endpoint leaks fullwidth secret host: %q", src)
	}
	// An ordinary fullwidth host stays readable (folded).
	learned = NewSessionValueStore().Observe(models.Exchange{
		Method: "GET", Status: 200,
		URL:          "https://ａｐｐ.example.test/form",
		ResponseBody: `{"csrf_token":"abc123"}`,
	})
	if !strings.Contains(learned[0].SourceEndpoint, "app.example.test") {
		t.Fatalf("ordinary fullwidth host not readable: %q",
			learned[0].SourceEndpoint)
	}
}
