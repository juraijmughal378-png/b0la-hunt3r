package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: identity/method leakage and
// lookalike splitting, stacked x-/underscore variant
// combos, canonical+obfuscated CL/TE pairing on the
// request side (response side already judged it),
// obfuscated+obfuscated response framing, cross-host
// aggregation, template secret segments, hand-built
// Detail scrubbing.

const h19Secret = "sk-live-9f27SECRETVALUE"

// Secret/email/oversized identity labels must never print,
// distinct secret labels must not merge, and lookalike
// spellings of one identity aggregate into one.
func TestH19IdentityLeakageAndSplitting(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	for _, label := range []string{
		h19Secret, "alice " + h19Secret, "alice@example.test",
		"ghp_9f27SECRETVALUE", strings.Repeat("a", 500),
	} {
		ex := exchange(200, both, hdr())
		ex.IdentityLabel = label
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 {
			t.Fatalf("label %q entries = %+v", label, entries)
		}
		joined := strings.Join(entries[0].Identities, ",")
		if strings.Contains(joined, "SECRETVALUE") ||
			strings.Contains(joined, "alice@example.test") ||
			strings.Contains(entries[0].Detail(), "SECRETVALUE") ||
			len(joined) > 140 {
			t.Errorf("label %q leaked/unbounded: %q detail %q",
				label, joined, entries[0].Detail())
		}
	}

	// Two distinct secret labels stay two identities.
	var exchanges []models.Exchange
	for _, label := range []string{
		"sk-live-AAAAAAAAAAAAAAAA", "sk-live-BBBBBBBBBBBBBBBB",
	} {
		ex := exchange(200, both, hdr())
		ex.IdentityLabel = label
		exchanges = append(exchanges, ex)
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || len(entries[0].Identities) != 2 {
		t.Fatalf("distinct secret labels merged: %+v", entries)
	}

	// Lookalike spellings of alice are one identity.
	exchanges = nil
	for _, label := range []string{
		"Alice", "alice", "ａlice", "аlice", "alice\u00ad",
		"alice\u2060", "ALICE",
	} {
		ex := exchange(200, both, hdr())
		ex.IdentityLabel = label
		exchanges = append(exchanges, ex)
	}
	entries = Analyze(exchanges)
	if len(entries) != 1 || len(entries[0].Identities) != 1 ||
		entries[0].Identities[0] != "alice" {
		t.Fatalf("lookalike identities split: %+v", entries)
	}
}

// A credential recorded as the method must not print,
// oversized methods are bounded, and fullwidth spellings
// aggregate with the plain verb.
func TestH19MethodLeakageAndSplitting(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	for _, method := range []string{
		"Bearer " + h19Secret, h19Secret, strings.Repeat("P", 500),
	} {
		ex := exchange(200, both, hdr())
		ex.Method = method
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 {
			t.Fatalf("method %q entries = %+v", method, entries)
		}
		if strings.Contains(entries[0].Method, "SECRETVALUE") ||
			strings.Contains(entries[0].Detail(), "SECRETVALUE") ||
			len(entries[0].Method) > 20 {
			t.Errorf("method %q leaked/unbounded: %q",
				method, entries[0].Method)
		}
	}

	var exchanges []models.Exchange
	for _, method := range []string{"POST", "ＰＯＳＴ", "post", "PO\u200bST"} {
		ex := exchange(200, both, hdr())
		ex.Method = method
		exchanges = append(exchanges, ex)
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || entries[0].Method != "POST" ||
		entries[0].Hits != len(exchanges) {
		t.Fatalf("fullwidth method split: %+v", entries)
	}
}

// Stacking the x- prefix with the underscore spelling (or
// internal whitespace with underscore) is the same
// obfuscated shape; valid distinct names stay quiet.
func TestH19StackedVariantCombosLoud(t *testing.T) {
	for _, name := range []string{
		"x_transfer_encoding", "x_transfer-encoding",
		"x-transfer_encoding", "x transfer_encoding",
		"x_transfer_encoding:chunked",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		e, ok := verdicts(entries)[VerdictTEObfuscatedName]
		if !ok || !e.Loud {
			t.Errorf("TE name %q entries = %+v, want loud obfuscated-TE",
				name, entries)
		}
		if strings.Contains(e.Detail(), "chunked") {
			t.Errorf("TE name %q detail leaks glued value: %q",
				name, e.Detail())
		}
	}
	for _, name := range []string{
		"x_content_length", "x-content_length", "x_content-length",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr(name, "transfer-encoding"), hdr()),
		})
		e, ok := verdicts(entries)[VerdictCLObfuscatedName]
		if !ok || !e.Loud {
			t.Errorf("CL name %q entries = %+v, want loud obfuscated-CL",
				name, entries)
		}
	}
	// Lookalikes stay quiet.
	for _, name := range []string{
		"x_transfer_encoding_foo", "transfer--encoding",
		"x--transfer-encoding",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		if _, ok := verdicts(entries)[VerdictTEObfuscatedName]; ok {
			t.Errorf("lookalike %q flagged obfuscated: %+v", name, entries)
		}
	}
}

// Canonical partner + obfuscated other half is ambiguous
// CL+TE framing on the request side too (the response
// side already judged it), and obfuscated+obfuscated is
// the same shape on both sides. Refused is the good
// rejection, inventoried quiet; chunked-only stays quiet
// inventory and never doubles beside a CL+TE verdict.
func TestH19CanonicalPlusObfuscatedPairing(t *testing.T) {
	served := []struct {
		name string
		req  []models.HeaderRecord
	}{
		{"cl+obfTE", hdr("content-length", "transfer_encoding")},
		{"obfCL+te", hdr("content_length", "transfer-encoding")},
		{"obfCL+obfTE", hdr("content_length", "transfer_encoding")},
		{"paddedCL+te", hdr(" content-length", "transfer-encoding")},
	}
	for _, tc := range served {
		entries := Analyze([]models.Exchange{
			exchange(200, tc.req, hdr()),
		})
		by := verdicts(entries)
		e, ok := by[VerdictCLTEBothServed]
		if !ok || !e.Loud {
			t.Errorf("%s entries = %+v, want loud CL+TE served",
				tc.name, entries)
		}
		if _, ok := by[VerdictChunkedRequest]; ok {
			t.Errorf("%s also chunked: %+v", tc.name, entries)
		}
	}
	// Refused pairing is the good rejection: quiet, no loud.
	entries := Analyze([]models.Exchange{
		exchange(400, hdr("content-length", "transfer_encoding"), hdr()),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCLTEBothRefused ||
		entries[0].Loud {
		t.Fatalf("refused cl+obfTE entries = %+v", entries)
	}
	// Obfuscated TE alone refused still produces nothing.
	entries = Analyze([]models.Exchange{
		exchange(400, hdr("transfer_encoding"), hdr()),
	})
	if len(entries) != 0 {
		t.Fatalf("refused obfTE alone entries = %+v, want none", entries)
	}
	// Response obfuscated+obfuscated is ambiguous framing.
	entries = Analyze([]models.Exchange{
		exchange(200, hdr(), hdr("content_length", "transfer_encoding")),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictResponseCLTE]; !ok || !e.Loud {
		t.Fatalf("response obf+obf entries = %+v, want loud response CL+TE",
			entries)
	}
}

// The same path on different hosts is different framing
// evidence and must not merge hits/identities; origin
// spellings of one host aggregate.
func TestH19CrossHostNotMerged(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	mk := func(url, identity string) models.Exchange {
		ex := exchange(200, both, hdr())
		ex.URL, ex.IdentityLabel = url, identity
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("https://a.example.test/submit", "alice"),
		mk("https://b.example.test/submit", "bob"),
	})
	if len(entries) != 2 {
		t.Fatalf("cross-host merged: %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Fatalf("cross-host entry = %+v", e)
		}
	}
	// One host, many spellings: one entry.
	entries = Analyze([]models.Exchange{
		mk("https://app.example.test/submit", "alice"),
		mk("https://app.example.test.:0443/submit", "alice"),
		mk("https://user:pass@app.example.test/submit", "alice"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("origin spellings split: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "pass") {
		t.Fatalf("detail leaks userinfo: %q", entries[0].Detail())
	}
	// Loopback spellings aggregate.
	entries = Analyze([]models.Exchange{
		mk("http://localhost:8080/submit", "alice"),
		mk("http://127.0.0.1:8080/submit", "alice"),
		mk("http://[::1]:8080/submit", "alice"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 {
		t.Fatalf("loopback spellings split: %+v", entries)
	}
}

// Template segments carrying secrets redact, oversized
// segments bound, fullwidth route words aggregate with
// the plain spelling, plain structure survives.
func TestH19TemplateSecretSegments(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	for _, raw := range []string{
		"https://app.example.test/reset/{" + h19Secret + "}",
		"https://app.example.test/api/password=" + h19Secret,
		"https://app.example.test/api/user:" + h19Secret,
		"https://app.example.test/api/" + strings.Repeat("x", 500),
	} {
		ex := exchange(200, both, hdr())
		ex.URL = raw
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 {
			t.Fatalf("url %q entries = %+v", raw, entries)
		}
		if strings.Contains(entries[0].Template, "SECRETVALUE") ||
			strings.Contains(entries[0].Detail(), "SECRETVALUE") ||
			len(entries[0].Template) > 80 {
			t.Errorf("url %q template leaked/unbounded: %q",
				raw, entries[0].Template)
		}
	}

	mk := func(url string) models.Exchange {
		ex := exchange(200, both, hdr())
		ex.URL = url
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk("https://app.example.test/submit"),
		mk("https://app.example.test/ｓubmit"),
		mk("https://app.example.test/sub\u200bmit"),
	})
	if len(entries) != 1 || entries[0].Template != "/submit" ||
		entries[0].Hits != 3 {
		t.Fatalf("lookalike route split: %+v", entries)
	}
	// Plain structure survives.
	ex := mk("https://app.example.test/password-reset/{userId}")
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 ||
		entries[0].Template != "/password-reset/{userId}" {
		t.Fatalf("plain template mangled: %+v", entries)
	}
}

// A hand-built Entry cannot leak through Detail either.
func TestH19HandBuiltDetailScrubbed(t *testing.T) {
	e := Entry{
		Template:   "/reset/{" + h19Secret + "}",
		Method:     "Bearer " + h19Secret,
		Verdict:    VerdictTEObfuscatedName,
		Loud:       true,
		Identities: []string{h19Secret, "alice@example.test"},
		Hits:       1,
		Statuses:   []int{200},
		Headers:    []string{h19Secret},
	}
	d := e.Detail()
	if strings.Contains(d, "SECRETVALUE") ||
		strings.Contains(d, "alice@example.test") {
		t.Fatalf("hand-built detail leaks: %q", d)
	}
	// Ordinary hand-built entry renders unchanged in shape.
	e = Entry{Template: "/submit", Method: "POST",
		Verdict: VerdictCLTEBothServed, Loud: true,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); !strings.Contains(d, "POST /submit") ||
		!strings.Contains(d, "alice") {
		t.Fatalf("ordinary detail mangled: %q", d)
	}
}
