package loginthrottle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-26 wave-6: disguised auth segments/bodies/labels
// judge like plain spellings, RateLimit-* headers are
// throttle evidence, inet_aton host spellings pool, and
// hand-built Detail cannot inflate.
func TestReview20261226DisguisedAuthSurface(t *testing.T) {
	for _, path := range []string{"/ｌｏｇｉｎ", "/𝗹𝗼𝗴𝗶𝗻", "/ʟᴏɢɪɴ", "/log\u200bin"} {
		xs := make([]models.Exchange, 0, 8)
		for i := 0; i < 8; i++ {
			xs = append(xs, ex("alice", "POST", "https://app.example.test"+path, 401))
		}
		out := Analyze(xs)
		if len(out) != 1 || out[0].Verdict != VerdictNoThrottleObserved {
			t.Fatalf("disguised login %q evaded: %+v", path, out)
		}
	}
	// Homoglyph lockout body is still lockout evidence.
	xs := failures("alice", 8, 401)
	xs = append(xs, exBody("alice", "POST", "https://api.example.test/login", 403,
		"account lоcked"))
	if out := Analyze(xs); len(out) != 1 || out[0].Verdict != VerdictThrottleObserved {
		t.Fatalf("homoglyph lockout body evaded: %+v", out)
	}
	// Fullwidth secret label must not print readable.
	xs = failures("ｇｈｐ_hunter2secretvalue", 8, 401)
	out := Analyze(xs)
	if len(out) != 1 || strings.Contains(out[0].Detail(), "hunter2") {
		t.Fatalf("fullwidth secret label leaked: %+v", out)
	}
	// RateLimit-* header on a refusal is throttle evidence.
	xs = failures("alice", 8, 401)
	throttled := ex("alice", "POST", "https://api.example.test/login", 403)
	throttled.ResponseHeaders = []models.HeaderRecord{
		{Name: "X-RateLimit-Remaining", Present: true}}
	xs = append(xs, throttled)
	if out := Analyze(xs); len(out) != 1 || out[0].Verdict != VerdictThrottleObserved {
		t.Fatalf("RateLimit header not evidence: %+v", out)
	}
	// inet_aton spellings of loopback pool with localhost.
	xs = nil
	for i := 0; i < 4; i++ {
		xs = append(xs, ex("alice", "POST", "http://127.1/login", 401))
		xs = append(xs, ex("alice", "POST", "http://2130706433/login", 401))
	}
	out = Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoThrottleObserved {
		t.Fatalf("aton hosts split failures: %+v", out)
	}
	// Positive control: plain login unchanged.
	if out := Analyze(failures("alice", 8, 401)); len(out) != 1 ||
		out[0].Verdict != VerdictNoThrottleObserved {
		t.Fatalf("plain control broke: %+v", out)
	}
}

func TestReview20261226DetailHonesty(t *testing.T) {
	e := Entry{Method: "POST", Endpoint: "https://app.example.test/login",
		Verdict:  VerdictNoThrottleObserved,
		Failures: map[string]int{"alice,bob": 8, "mallory": -3}}
	d := e.Detail()
	if strings.Contains(d, "alice,bob") || strings.Contains(d, "mallory=-3") ||
		strings.Contains(d, "5 failed") {
		t.Fatalf("hand-built detail inflated/forged: %q", d)
	}
	e = Entry{Method: "POST", Endpoint: "https://app.example.test/login",
		Verdict: VerdictThrottleObserved, Throttled: -2, Hits: -9}
	if d := e.Detail(); strings.Contains(d, "-2") || strings.Contains(d, "-9") {
		t.Fatalf("negative counts printed: %q", d)
	}
}
