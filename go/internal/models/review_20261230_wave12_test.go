package models

import (
	"strings"
	"testing"
)

// Wave12 2026-12-30 (lane CP, third pass): a credential
// noun carrying a suffix after it — the AWS config shape
// aws_secret_access_key, secretAccessKey, passwordHash —
// named its value to no rule: credentialPhrase allowed a
// prefix before the noun but nothing after it, so the
// value (slash-bearing, so no token run masked it either)
// printed verbatim.
func TestWave12CredentialNounSuffix(t *testing.T) {
	for _, tc := range []struct{ in, secret string }{
		{"aws_secret_access_key = AbCdEfGh12345678/IjKlMnOp/QrStUvWxYz012345", "AbCdEfGh12345678"},
		{"secret_access_key: abc123xyz789", "abc123xyz789"},
		{"secretAccessKey: abc123xyz789", "abc123xyz789"},
		{"password_hash: abc123xyz789", "abc123xyz789"},
		{"passwordHash: abc123xyz789", "abc123xyz789"},
		{"token_value=abc123xyz789", "abc123xyz789"},
		{"api_key_id: abc123xyz789", "abc123xyz789"},
	} {
		if out := scrubTokenShapes(tc.in); strings.Contains(out, tc.secret) {
			t.Errorf("scrubTokenShapes(%q) = %q, leaks %q", tc.in, out, tc.secret)
		}
		if out := scrubObjectID(tc.in); strings.Contains(out, tc.secret) {
			t.Errorf("scrubObjectID(%q) = %q, leaks %q", tc.in, out, tc.secret)
		}
	}
	// Positive controls: a lowercase glued tail is a
	// different word (tokenizer, secretary, passwordless)
	// and a space-separated noun phrase is prose; both
	// stay readable.
	for _, in := range []string{
		"tokenizer: bert-base",
		"secretary: office",
		"passwordless: enabled",
		"token bucket: refill",
		"secret santa: alice123",
		"author: alice123",
	} {
		if out := scrubTokenShapes(in); out != in {
			t.Errorf("scrubTokenShapes(%q) = %q, want unchanged", in, out)
		}
	}
}

// Wave12 2026-12-30 (lane CP, third pass): a host-source
// whose host is the wildcard — https://*, *:8080 —
// allows scripts from any host exactly as the bare *
// and the wave8 scheme-source do, but ScriptWildcard
// stayed false.
func TestWave12CSPHostWildcard(t *testing.T) {
	for _, raw := range []string{
		"script-src https://*",
		"script-src http://*",
		"script-src https://*:*",
		"script-src https://*:8080",
		"script-src *:*",
		"script-src *:8080",
		"default-src https://*",
		"script-src 'self'; script-src-elem https://*",
	} {
		if shape := ParseCSPShape(raw); !shape.ScriptWildcard {
			t.Fatalf("%q: ScriptWildcard=false, shape=%+v", raw, shape)
		}
	}
	// Positive controls: a subdomain wildcard, a specific
	// host (any port), and a host wildcard outside the
	// script policy are not script wildcards.
	for _, raw := range []string{
		"script-src https://*.example.com",
		"script-src *.example.com",
		"script-src https://cdn.example.com:*",
		"script-src cdn.example.com:8080",
		"script-src 'self'; img-src https://*",
	} {
		if shape := ParseCSPShape(raw); shape.ScriptWildcard {
			t.Fatalf("%q: ScriptWildcard=true, shape=%+v", raw, shape)
		}
	}
}
