package passwordpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 14 (2026-12-16): adversarial FP/TP/boundary.

func TestHardeningUnquotedAttributes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action=/signup><input type=password autocomplete=new-password minlength=6></form>`),
	})
	v := verdicts(entries)
	if !v[VerdictWeakMinlength].Loud {
		t.Fatalf("unquoted attrs missed: %+v", entries)
	}
	if _, ok := v[VerdictNoNewPasswordAutocomplete]; ok {
		t.Fatalf("unquoted autocomplete=new-password not read: %+v", entries)
	}
}

func TestHardeningDataAttributesAndInertForms(t *testing.T) {
	for name, body := range map[string]string{
		"data-type": `<form action="/signup"><input data-type="password" type="text"></form>`,
		"comment":   `<!-- <form action="/signup"><input type="password"></form> -->`,
		"script":    `<script>var s='<form action="/signup"><input type="password"></form>';</script>`,
		"template":  `<template><form action="/signup"><input type="password"></form></template>`,
	} {
		if entries := Analyze([]models.Exchange{page("https://app.example.test/signup", body)}); len(entries) != 0 {
			t.Errorf("%s: entries = %+v, want none", name, entries)
		}
	}
	// data-minlength must not dress up a form with no real one.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" data-minlength="16" autocomplete="new-password"></form>`),
	})
	if !verdicts(entries)[VerdictNoMinlength].Loud {
		t.Fatalf("data-minlength shadowed: %+v", entries)
	}
}

func TestHardeningAutocompleteTokenList(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete="section-blue new-password" minlength="16"></form>`),
		page("https://app.example.test/account",
			`<form action="/account/change-password"><input type="password" autocomplete="section-blue current-password"></form>`),
	})
	v := verdicts(entries)
	if _, ok := v[VerdictNoNewPasswordAutocomplete]; ok {
		t.Fatalf("token-list new-password not read: %+v", entries)
	}
	if _, ok := v[VerdictStrongShape]; !ok {
		t.Fatalf("strong shape missed: %+v", entries)
	}
	if len(entries) != 1 {
		t.Fatalf("current-password token list counted: %+v", entries)
	}
}

func TestHardeningMinlengthAndPatternBoundaries(t *testing.T) {
	// Huge minlength is strong, not absent; "12abc" is invalid
	// HTML and counts as no minlength; empty pattern is no pattern.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete="new-password" minlength="99999999999999999999"></form>`),
	})
	if _, ok := verdicts(entries)[VerdictStrongShape]; !ok || len(entries) != 1 {
		t.Fatalf("huge minlength = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><input type="password" autocomplete="new-password" minlength="12abc" pattern=""></form>`),
	})
	if !verdicts(entries)[VerdictNoMinlength].Loud {
		t.Fatalf("invalid minlength/empty pattern dressed as policy: %+v", entries)
	}
}

func TestHardeningFormKindWordsEntitiesAndDetail(t *testing.T) {
	if got := formKind("/login", "/login", "Already registered? Sign in"); got != "" {
		t.Fatalf("registered manufactured kind %q", got)
	}
	if got := formKind("/welcome", "/welcome", "Sign&nbsp;up"); got != "signup" {
		t.Fatalf("entity sign-up = %q", got)
	}
	ex := page("https://app.example.test/signup",
		`<form action="/signup"><input type="password"></form>`+strings.Repeat("x", 1<<20))
	ex.IdentityLabel = "alice\nforged"
	entries := Analyze([]models.Exchange{ex})
	if len(entries) == 0 || strings.Contains(entries[0].Detail(), "\nforged") {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHardeningScannerBranches(t *testing.T) {
	for name, body := range map[string]string{
		"plaintext": `<plaintext><form action="/signup"><input type="password"></form>`,
		"title":     `<title><form action="/signup"><input type="password"></form></title>`,
		"bogus":     `<!doctype html><?pi?><p>Sign up</p>`,
	} {
		if entries := Analyze([]models.Exchange{page("https://app.example.test/signup", body)}); len(entries) != 0 {
			t.Errorf("%s: %+v", name, entries)
		}
	}
	// Nested form start ignored; inputs belong to the outer form.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/signup",
			`<form action="/signup"><form action="/login"><input type="password"></form>`),
	})
	if !verdicts(entries)[VerdictNoMinlength].Loud {
		t.Fatalf("nested form = %+v", entries)
	}
}
