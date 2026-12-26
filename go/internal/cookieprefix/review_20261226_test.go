package cookieprefix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-26 adversarial review: cross-origin pooling,
// disguised labels, secret/ID leakage, count inflation.
func TestReview20261226(t *testing.T) {
	hdr := func(prefix string) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: "set-cookie", Present: true,
			Cookies: []models.CookieFlags{{Prefix: prefix, PathRoot: true}}}}
	}
	ex := func(id, method, url, prefix string) models.Exchange {
		return models.Exchange{IdentityLabel: id, Method: method, URL: url,
			Status: 200, ResponseHeaders: hdr(prefix)}
	}
	// Homograph / math-letter hosts are different origins
	// and must not pool identities or hits.
	for _, twin := range []string{"https://\u0430.test/login", "https://\U0001d41a.test/login"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://a.test/login", "host"),
			ex("bob", "GET", twin, "host")})
		if len(entries) != 2 {
			t.Fatalf("host twin %q pooled: %+v", twin, entries)
		}
		for _, e := range entries {
			if len(e.Identities) != 1 || e.Hits != 1 {
				t.Errorf("host twin %q pooled identities/hits: %+v", twin, e)
			}
		}
	}
	// Positive controls: inet_aton, punycode/unicode and
	// ws default-port spellings are one origin and group.
	for _, pair := range [][2]string{
		{"https://127.1/login", "https://127.0.0.1/login"},
		{"https://xn--bcher-kva.test/login", "https://bücher.test/login"},
		{"ws://a.test/login", "ws://a.test:80/login"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], "host"), ex("bob", "GET", pair[1], "host")})
		if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
			t.Errorf("same origin %q/%q split: %+v", pair[0], pair[1], entries)
		}
	}
	// A small-cap twin is alice; a comma cannot forge a
	// second identity in Detail. (First-word judging is
	// pinned by wave39 and stays.)
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/login", "host"),
		ex("\u1d00\u029f\u026a\u1d04\u1d07", "GET", "https://a.test/login", "host")})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Errorf("small-cap twin split identity: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice, bob", "GET", "https://a.test/login", "host")})
	if len(entries) != 1 || strings.Contains(entries[0].Identities[0], ",") {
		t.Errorf("comma label forges identity list: %+v", entries)
	}
	// Secret labels beyond the old prefix list never print.
	for _, secret := range []string{"whsec_abcdefghij", "sk-abcdefghij", "npm_abcdefghij"} {
		entries := Analyze([]models.Exchange{
			ex(secret, "GET", "https://a.test/login", "host")})
		if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}~") ||
			strings.Contains(entries[0].Detail(), "abcdefghij") {
			t.Errorf("secret label %q leaked: %+v", secret, entries)
		}
	}
	// Spaced method padding aggregates with GET (pinned
	// wave39 padding semantics, positive control).
	entries = Analyze([]models.Exchange{
		ex("alice", " g e t ", "https://a.test/login", "host"),
		ex("bob", "GET", "https://a.test/login", "host")})
	if len(entries) != 1 || entries[0].Method != "GET" {
		t.Errorf("spaced method padding split: %+v", entries)
	}
	// Recorder-drift prefix categories still judge:
	// slash/colon/plus separators, reversed and glued
	// case spellings, small caps; and a small-cap header
	// name is still Set-Cookie.
	for _, prefix := range []string{
		"host/case", "host:case", "host+case", "case-host",
		"hostcase", "\u029c\u1d0f\ua731\u1d1b",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://a.test/login", prefix)})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("prefix category %q evaded judgement: %+v", prefix, entries)
		}
	}
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://a.test/login", Status: 200,
		ResponseHeaders: []models.HeaderRecord{{Name: "set coo\u1d0bie", Present: true,
			Cookies: []models.CookieFlags{{Prefix: "host", PathRoot: true}}}}}})
	if len(entries) != 1 {
		t.Errorf("small-cap set-cookie header evaded: %+v", entries)
	}
	// Count control: hits count cookie records (pinned:
	// 5000 cookies in one header aggregate 2500/2500), so
	// three records count three and two exchanges six —
	// no multiplication beyond the records present.
	dup := models.Exchange{IdentityLabel: "alice", Method: "GET",
		URL: "https://a.test/login", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{
				{Prefix: "host", PathRoot: true}, {Prefix: "host", PathRoot: true}}},
			{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{
				{Prefix: "host", PathRoot: true}}}}}
	if entries := Analyze([]models.Exchange{dup}); len(entries) != 1 || entries[0].Hits != 3 {
		t.Errorf("cookie-record hits miscounted: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{dup, dup}); len(entries) != 1 || entries[0].Hits != 6 {
		t.Errorf("two exchanges miscounted: %+v", entries)
	}
	// ID-shaped and credential-prefixed template segments
	// fold; an ordinary route word survives.
	for seg, leak := range map[string]string{
		"usr_41": "41", "42.json": "42", "-42": "42",
		"doc-9": "doc-9", "token-abcdefghij": "abcdefghij",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://a.test/users/"+seg, "host")})
		if len(entries) != 1 || strings.Contains(entries[0].Template, leak) {
			t.Errorf("segment %q leaked %q: %+v", seg, leak, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.test/password-reset", "host")})
	if len(entries) != 1 || !strings.Contains(entries[0].Template, "password-reset") {
		t.Errorf("ordinary route redacted: %+v", entries)
	}
}
