package ratelimit

import (
	"strings"
	"testing"
)

// 2026-12-26 wave-6: math/small-cap/circled disguises must
// judge like the plain spelling (sibling parity), a comma
// label must not forge an identity list, hand-built counts
// must not print negative/duplicated, and newer provider
// secret prefixes must redact.
func TestReview20261226DisguisedSpellings(t *testing.T) {
	// Math-bold sensitive segment is still sensitive.
	out := Analyze(served(20, "POST", "https://api.example.test/𝗼𝘁𝗽", captured()))
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits {
		t.Fatalf("math-bold otp evaded: %+v", out)
	}
	// Small-cap login segment is still the excluded login
	// surface, even beside a sensitive token.
	out = Analyze(served(20, "POST", "https://api.example.test/ʟᴏɢɪɴ/otp", captured()))
	if len(out) != 0 {
		t.Fatalf("small-cap login not excluded: %+v", out)
	}
	// Math-bold identity twin aggregates toward the
	// per-identity threshold.
	xs := append(served(10, "POST", "https://api.example.test/otp", captured()),
		served(10, "POST", "https://api.example.test/otp", captured())...)
	for i := 10; i < 20; i++ {
		xs[i].IdentityLabel = "𝗮𝗹𝗶𝗰𝗲"
	}
	out = Analyze(xs)
	if len(out) != 1 || out[0].Verdict != VerdictNoEvidenceManyHits ||
		len(out[0].Identities) != 1 {
		t.Fatalf("math-bold identity twin split: %+v", out)
	}
	// Math-bold method twin aggregates.
	xs = served(20, "POST", "https://api.example.test/otp", captured())
	for i := 10; i < 20; i++ {
		xs[i].Method = "𝗣𝗢𝗦𝗧"
	}
	out = Analyze(xs)
	if len(out) != 1 || out[0].Method != "POST" || out[0].Hits != 20 {
		t.Fatalf("math-bold method twin split: %+v", out)
	}
	// Math-bold Retry-After is throttle guidance.
	xs = append(served(20, "POST", "https://api.example.test/otp", captured()),
		ex("alice", "POST", "https://api.example.test/otp", 429, "",
			withHeader("𝗥𝗲𝘁𝗿𝘆-𝗔𝗳𝘁𝗲𝗿")))
	by := verdicts(Analyze(xs))
	if _, ok := by[Verdict429WithoutRetryAfter]; ok {
		t.Fatalf("math-bold Retry-After evaded: %+v", by)
	}
	if _, ok := by[VerdictHeadersObserved]; !ok {
		t.Fatalf("want headers observed: %+v", by)
	}
	// Positive control: plain spelling unchanged.
	out = Analyze(served(20, "POST", "https://api.example.test/otp", captured()))
	if len(out) != 1 || !out[0].Loud {
		t.Fatalf("plain control broke: %+v", out)
	}
}

func TestReview20261226LabelAndDetailHonesty(t *testing.T) {
	// Comma in one label must not print as two identities;
	// whsec_ secret label must redact.
	xs := served(20, "POST", "https://api.example.test/otp", captured())
	for i := range xs {
		xs[i].IdentityLabel = "alice,bob"
	}
	out := Analyze(xs)
	if len(out) != 1 || strings.Contains(out[0].Detail(), "alice, bob") {
		t.Fatalf("comma label forged identity list: %+v %q", out, out[0].Detail())
	}
	xs = served(20, "POST", "https://api.example.test/otp", captured())
	for i := range xs {
		xs[i].IdentityLabel = "whsec_hunter2secretvalue"
	}
	out = Analyze(xs)
	if len(out) != 1 || strings.Contains(out[0].Detail(), "hunter2") {
		t.Fatalf("whsec_ label leaked: %+v", out)
	}
	// Hand-built entry: negative counts, duplicate
	// identities/statuses must not print as recorded.
	e := Entry{Template: "/otp", Method: "POST", Verdict: VerdictNoEvidenceManyHits,
		Identities: []string{"alice", "alice"}, Hits: -5, Served: -1,
		Throttled: -2, Statuses: []int{200, 200, -1}}
	d := e.Detail()
	if strings.Contains(d, "-5") || strings.Contains(d, "alice, alice") ||
		strings.Contains(d, "200,200") || strings.Contains(d, ",-1") {
		t.Fatalf("hand-built detail inflated: %q", d)
	}
}
