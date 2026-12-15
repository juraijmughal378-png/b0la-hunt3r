package csrfguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-15. Tests encode the documented
// contract; failures are bugs reported to the parent, not
// fixed here.

func hardeningVerdicts(entries []Entry) []string {
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Verdict+" "+e.Method+" "+e.Template)
	}
	return out
}

func hardeningOnly(t *testing.T, entries []Entry, verdict string) Entry {
	t.Helper()
	got := byVerdict(entries, verdict)
	if len(got) != 1 {
		t.Fatalf("want exactly one %s, entries=%v (%+v)", verdict, hardeningVerdicts(entries), entries)
	}
	return got[0]
}

// A low-risk token anywhere in the path must not silence a
// dangerous action nested under (or beside) it: only a
// terminal logout/telemetry surface is low-risk.
func TestHardeningLowRiskTokenDoesNotSilenceDangerousSubpath(t *testing.T) {
	for _, path := range []string{
		"/analytics/transfer",
		"/telemetry/delete-account",
		"/account/logout/delete-user",
		"/ping/transfer-money",
		"/metrics/users/delete",
		"/beacon/transfer",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200),
		})
		got := byVerdict(entries, VerdictNoDefence)
		if len(got) != 1 || !got[0].Loud {
			t.Errorf("%s: want one loud no-defence, entries=%v", path, hardeningVerdicts(entries))
		}
	}
	// Common spellings of the low-risk surface itself stay quiet.
	for _, path := range []string{
		"/account/log-out", "/account/sign-out", "/account/userLogout",
		"/account/logout.php", "/telemetry", "/analytics/events",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200),
		})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("%s: low-risk surface flagged loud: %+v", path, e)
			}
		}
	}
}

// Infrastructure x-* headers are added by proxies on any
// request, forged or not; they are not a CSRF defence. A
// bare "x-" is not a header name at all.
func TestHardeningInfraHeadersAreNotDefence(t *testing.T) {
	for _, header := range []string{
		"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
		"x-real-ip", "x-original-forwarded-for", "x-",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, header),
		})
		got := byVerdict(entries, VerdictNoDefence)
		if len(got) != 1 || !got[0].Loud {
			t.Errorf("header %q: want one loud no-defence, entries=%v", header, hardeningVerdicts(entries))
		}
	}
}

// Token/fetch-metadata header spellings seen in the wild
// must be recognised as defences, not flagged loud.
func TestHardeningDefenceHeaderSpellings(t *testing.T) {
	cases := []struct{ header, defence string }{
		{"x-csrftoken", DefenceTokenHeader}, // Django X-CSRFToken
		{"xsrf-token", DefenceTokenHeader},
		{"x-xsrf", DefenceTokenHeader},
		{"referrer", DefenceReferer},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, tc.header),
		})
		got := byVerdict(entries, VerdictDefence)
		if len(got) != 1 {
			t.Errorf("header %q: want one defence entry, entries=%v", tc.header, hardeningVerdicts(entries))
			continue
		}
		e := got[0]
		if !reflect.DeepEqual(e.Defences, []string{tc.defence}) {
			t.Errorf("header %q: defences=%v want [%s]", tc.header, e.Defences, tc.defence)
		}
	}
	// Fetch-metadata is a browser-set defence signal; a
	// cross-site form cannot forge it.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200, "sec-fetch-site"),
	})
	for _, e := range entries {
		if e.Loud {
			t.Errorf("sec-fetch-site flagged loud: %+v", e)
		}
	}
}

// Recorder artefacts: surrounding whitespace on method and
// header names, and SameSite value casing, must not change
// the verdict.
func TestHardeningWhitespaceAndSameSiteCase(t *testing.T) {
	post := models.Exchange{
		IdentityLabel: "alice", Method: " post ",
		URL: "https://api.example.test/v1/transfer", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: " cookie ", Present: true},
			{Name: " origin ", Present: true},
		},
		ResponseHeaders: []models.HeaderRecord{},
	}
	entries := Analyze([]models.Exchange{post})
	if got := byVerdict(entries, VerdictDefence); len(got) != 1 ||
		got[0].Method != "POST" || !reflect.DeepEqual(got[0].Defences, []string{DefenceOrigin}) {
		t.Errorf("whitespace method/headers: entries=%v (%+v)", hardeningVerdicts(entries), entries)
	}

	for _, tc := range []struct {
		sameSite string
		secure   bool
		verdict  string
	}{
		{"Lax", true, VerdictDefence},
		{"STRICT", true, VerdictDefence},
		{"None", false, VerdictWeakCookie},
		{"Invalid", true, VerdictWeakCookie},
	} {
		p := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
		p.ResponseHeaders = []models.HeaderRecord{
			{Name: " set-cookie ", Present: true,
				Cookies: []models.CookieFlags{session(tc.sameSite, tc.secure)}},
		}
		entries := Analyze([]models.Exchange{p})
		if len(byVerdict(entries, tc.verdict)) != 1 {
			t.Errorf("SameSite=%q secure=%v: want one %s, entries=%v",
				tc.sameSite, tc.secure, tc.verdict, hardeningVerdicts(entries))
		}
	}
}

// SameSite posture is a property of one host's cookie: a
// strong cookie on host A must not suppress host B's loud
// verdict on the same path, and a weak cookie on A must
// not flag B.
func TestHardeningSameSitePostureIsPerHost(t *testing.T) {
	strong := cookiePost("alice", "https://a.example.test/v1/transfer", 200)
	strong.ResponseHeaders = []models.HeaderRecord{setCookie(session("lax", true))}
	entries := Analyze([]models.Exchange{strong,
		cookiePost("alice", "https://b.example.test/v1/transfer", 200)})
	if len(byVerdict(entries, VerdictDefence)) != 1 ||
		len(byVerdict(entries, VerdictNoDefence)) != 1 {
		t.Errorf("strong cookie leaked across hosts: %+v", entries)
	}

	weak := cookiePost("alice", "https://a.example.test/v1/transfer", 200)
	weak.ResponseHeaders = []models.HeaderRecord{setCookie(session("invalid", true))}
	entries = Analyze([]models.Exchange{weak,
		cookiePost("bob", "https://b.example.test/v1/transfer", 200)})
	w := hardeningOnly(t, entries, VerdictWeakCookie)
	if w.Hits != 1 || !reflect.DeepEqual(w.Identities, []string{"alice"}) {
		t.Errorf("weak cookie leaked across hosts: %+v", w)
	}
}

// Short/opaque identifier segments must fold, never print
// verbatim into the template.
func TestHardeningTemplateFoldsShortOpaqueIDs(t *testing.T) {
	for _, seg := range []string{"abc123", "u12345", "123abc", "-123", "a1b2c3"} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/users/"+seg+"/transfer", 200),
		})
		e := hardeningOnly(t, entries, VerdictNoDefence)
		if strings.Contains(e.Template, seg) || !strings.Contains(e.Template, "{id}") {
			t.Errorf("segment %q printed verbatim: template=%q", seg, e.Template)
		}
	}
	// Dot segments resolve to the same template, so posture
	// recorded on the resolved path governs.
	get := models.Exchange{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             "https://api.example.test/v1/transfer",
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session("lax", true))},
	}
	entries := Analyze([]models.Exchange{get,
		cookiePost("alice", "https://api.example.test/v1/../v1/transfer", 200)})
	if len(byVerdict(entries, VerdictDefence)) != 1 ||
		len(byVerdict(entries, VerdictNoDefence)) != 0 {
		t.Errorf("dot-segment path split from its template: %+v", entries)
	}
}

// Identity labels differing only in surrounding whitespace
// are one identity; an empty label is not an identity.
func TestHardeningIdentityLabelNormalisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost(" alice ", "https://api.example.test/v1/transfer", 200),
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
		cookiePost("", "https://api.example.test/v1/transfer", 200),
	})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if e.Hits != 3 || !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Errorf("identity normalisation: %+v", e)
	}
}

// Boundaries, determinism, input immutability and slice
// independence (contract checks that should already hold).
func TestHardeningBoundariesDeterminismImmutability(t *testing.T) {
	for _, status := range []int{199, 300} {
		if entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", status),
		}); len(entries) != 0 {
			t.Errorf("status %d judged: %+v", status, entries)
		}
	}
	for _, status := range []int{200, 299} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", status),
		})
		hardeningOnly(t, entries, VerdictNoDefence)
	}

	in := []models.Exchange{
		cookiePost("bob", "https://api.example.test/v1/transfer?token=do-not-leak#frag", 201, "origin"),
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
	}
	snapshot := reflect.DeepEqual(in[0].RequestHeaders,
		[]models.HeaderRecord{hdr("cookie"), hdr("origin")})
	first := Analyze(in)
	second := Analyze(in)
	if !reflect.DeepEqual(first, second) {
		t.Errorf("non-deterministic: %+v vs %+v", first, second)
	}
	if !snapshot || in[0].Method != "POST" || len(in[0].RequestHeaders) != 2 {
		t.Errorf("input mutated: %+v", in[0])
	}
	for _, e := range first {
		if strings.Contains(e.Template+e.Detail(), "do-not-leak") {
			t.Errorf("query/fragment leaked: %+v", e)
		}
	}
	// Mutating a returned slice must not affect a fresh run.
	if len(first) > 0 && len(first[0].Identities) > 0 {
		first[0].Identities[0] = "mutated"
		if again := Analyze(in); reflect.DeepEqual(again, first) {
			t.Errorf("returned slices alias internal state")
		}
	}
	// Duplicate header records: absent + present = present.
	post := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	post.RequestHeaders = append(post.RequestHeaders,
		models.HeaderRecord{Name: "origin", Present: false}, hdr("origin"))
	entries := Analyze([]models.Exchange{post})
	hardeningOnly(t, entries, VerdictDefence)
}
