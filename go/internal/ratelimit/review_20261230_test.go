package ratelimit

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane AQ (residual from lane AJ): the group
// key was method+path-template only, so hits, throttle
// evidence and header-capture pooled across hosts.
// Twenty served hits split over two hosts fabricated the
// loud verdict, and a 429 on one host suppressed the
// loud verdict on another. Grouping is per origin
// (scheme://host) plus template; Template stays
// path-only, Origin carries the attribution.
func TestReview30CrossHostNoPooling(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://a.example.test/otp/verify", "https://b.example.test/otp/verify"},
		{"http://a.example.test/otp/verify", "https://a.example.test/otp/verify"},
		{"https://a.example.test/otp/verify", "https://a.example.test:8443/otp/verify"},
		{"/otp/verify", "https://a.example.test/otp/verify"},
	} {
		xs := append(served(10, "POST", pair[0], captured()),
			served(10, "POST", pair[1], captured())...)
		if out := Analyze(xs); len(out) != 0 {
			t.Errorf("10+10 across %q / %q pooled into a verdict: %+v",
				pair[0], pair[1], out)
		}
	}
	// Positive control: 20 on one host still loud, with
	// the origin attributed and Template still path-only.
	out := Analyze(served(20, "POST",
		"https://a.example.test/otp/verify", captured()))
	if len(out) != 1 || !out[0].Loud ||
		out[0].Verdict != VerdictNoEvidenceManyHits ||
		out[0].Origin != "https://a.example.test" ||
		out[0].Template != "/otp/verify" || out[0].Hits != 20 {
		t.Fatalf("single-host control: %+v", out)
	}
	if !strings.Contains(out[0].Detail(),
		"POST https://a.example.test/otp/verify") {
		t.Fatalf("detail must attribute the origin: %s", out[0].Detail())
	}
	// Relative recordings keep the empty origin.
	out = Analyze(served(20, "POST", "/otp/verify", captured()))
	if len(out) != 1 || !out[0].Loud || out[0].Origin != "" ||
		!strings.HasPrefix(out[0].Detail(), "POST /otp/verify:") {
		t.Fatalf("relative control: %+v", out)
	}
}

func TestReview30EvidenceAndCaptureNotPooledAcrossHosts(t *testing.T) {
	// A guided 429 on host B must not suppress host A's
	// loud verdict, nor inflate A's counts.
	xs := served(20, "POST", "https://a.example.test/otp", captured())
	xs = append(xs, ex("alice", "POST", "https://b.example.test/otp",
		429, "", withHeader("retry-after")))
	out := Analyze(xs)
	// Loud A, plus B's coexisting headers/throttle pair.
	if len(out) != 3 {
		t.Fatalf("want loud A + headers/throttle B, got %+v", out)
	}
	for _, e := range out {
		switch e.Origin {
		case "https://a.example.test":
			if e.Verdict != VerdictNoEvidenceManyHits || !e.Loud ||
				e.Hits != 20 || e.Throttled != 0 {
				t.Errorf("host A suppressed/pooled: %+v", e)
			}
		case "https://b.example.test":
			if e.Hits != 1 || e.Served != 0 || e.Throttled != 1 ||
				e.Loud {
				t.Errorf("host B entry pooled: %+v", e)
			}
		default:
			t.Errorf("unexpected origin: %+v", e)
		}
	}
	// Header capture on host B must not make host A's
	// uncaptured recording judgeable as loud.
	xs = served(20, "POST", "https://a.example.test/otp", nil)
	xs = append(xs, served(1, "POST", "https://b.example.test/otp", captured())...)
	out = Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictUnjudgeable ||
		out[0].Loud || out[0].Origin != "https://a.example.test" {
		t.Fatalf("capture pooled across hosts: %+v", out)
	}
}

func TestReview30SameHostSpellingsPool(t *testing.T) {
	// Case, trailing dot, default port, userinfo,
	// fullwidth and percent-encoded host spellings are
	// one origin; splitting them would drop a real
	// 20-hit endpoint below threshold.
	var exchanges []models.Exchange
	for _, spelling := range []struct {
		url string
		n   int
	}{
		{"https://api.example.test/otp", 4},
		{"https://API.EXAMPLE.TEST./otp", 4},
		{"https://api.example.test:443/otp", 4},
		{"https://user:hunter2secret@api.example.test/otp", 4},
		{"https://ａｐｉ.example.test/otp", 2},
		{"https://%61pi.example.test/otp", 2},
	} {
		exchanges = append(exchanges,
			served(spelling.n, "POST", spelling.url, captured())...)
	}
	entries := Analyze(exchanges)
	if len(entries) != 1 || !entries[0].Loud ||
		entries[0].Hits != 20 ||
		entries[0].Origin != "https://api.example.test" {
		t.Fatalf("same-host spellings split: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "hunter2secret") ||
		strings.Contains(entries[0].Origin, "hunter2secret") {
		t.Fatalf("userinfo leaked: %+v %s", entries[0], entries[0].Detail())
	}
	// inet_aton spellings of one address pool too.
	aton := append(served(10, "POST", "https://127.0.0.1/otp", captured()),
		served(10, "POST", "https://127.1/otp", captured())...)
	entries = Analyze(aton)
	if len(entries) != 1 || !entries[0].Loud ||
		entries[0].Origin != "https://127.0.0.1" {
		t.Fatalf("aton spellings split: %+v", entries)
	}
}

func TestReview30SecretHostRedactedNotPooled(t *testing.T) {
	secretHost := "https://ghp_1234567890abcdefghij.example.test/otp"
	out := Analyze(served(20, "POST", secretHost, captured()))
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("secret-host endpoint must still inventory: %+v", out)
	}
	if strings.Contains(out[0].Origin, "ghp_") ||
		strings.Contains(out[0].Detail(), "ghp_") ||
		!strings.Contains(out[0].Origin, "{redacted}") {
		t.Fatalf("secret host leaked: %+v %s", out[0], out[0].Detail())
	}
	// Two distinct secret hosts must not pool through
	// the redaction.
	xs := append(served(10, "POST", secretHost, captured()),
		served(10, "POST",
			"https://ghp_abcdefghij1234567890.example.test/otp",
			captured())...)
	if out := Analyze(xs); len(out) != 0 {
		t.Fatalf("distinct secret hosts pooled: %+v", out)
	}
	// Hand-built entry: secret/userinfo origin must not
	// print at render either.
	e := Entry{Origin: "https://user:hunter2secret@ghp_1234567890abcdefghij.example.test",
		Template: "/otp", Method: "POST",
		Verdict: VerdictNoEvidenceManyHits, Hits: 20, Served: 20,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if d := e.Detail(); strings.Contains(d, "hunter2secret") ||
		strings.Contains(d, "ghp_") {
		t.Fatalf("hand-built origin leaked: %s", d)
	}
}
