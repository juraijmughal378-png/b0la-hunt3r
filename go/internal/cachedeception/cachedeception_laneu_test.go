package cachedeception

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane U adversarial review (2026-12-23): matrix parameters
// trailing the static suffix, the admin private segment
// (cachepoison parity), and e-mail-shaped private field
// names were missed.

// A matrix parameter appended after the deception suffix
// does not hide it: the origin strips ;jsessionid=… and
// serves the private route, the cache keys the .css
// spelling. The matrix value never records.
func TestLaneUMatrixParameterAfterSuffix(t *testing.T) {
	const secret = "matrix-secret-12345"
	for _, tc := range []struct{ url, suffix string }{
		{"https://app.example.test/account.css;jsessionid=" + secret, ".css"},
		{"https://app.example.test/account.css;v=1", ".css"},
		{"https://app.example.test/account;.css;jsessionid=" + secret, ";.css"},
		{"https://app.example.test/orders/42.png;jsessionid=" + secret, ".png"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", tc.url, 200, privateBody),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed || e.Suffix != tc.suffix {
			t.Fatalf("%s entry = %+v", tc.url, e)
		}
		if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Detail(), secret) {
			t.Fatalf("matrix value leaked: %+v / %s", e, e.Detail())
		}
	}
	// Pinned quiet shapes stay quiet: a ;-parameter that is
	// not exactly a suffix, with no suffix on the head.
	for _, url := range []string{
		"https://app.example.test/account;foo.css",
		"https://app.example.test/account;jsessionid=abc.css",
		"https://app.example.test/account;v=1",
	} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, privateBody),
		}); len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", url, entries)
		}
	}
}

// /admin.css is the same deception shape as /account.css;
// cachepoison already treats admin as private-looking.
func TestLaneUAdminSegment(t *testing.T) {
	for _, url := range []string{
		"https://app.example.test/admin.css",
		"https://app.example.test/admin/avatar.png",
		"https://app.example.test/Admin;.js",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", url, 200, privateBody),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("%s verdict = %s", url, e.Verdict)
		}
	}
	// Exact match only: administrator is not admin.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/administrator.css", 200, privateBody),
	}); len(entries) != 0 {
		t.Fatalf("administrator entries = %+v, want none", entries)
	}
}

// e-mail / eMail / user_e_mail are the email field spelled
// with a separator or camel hump; lookalike keys fold too.
func TestLaneUEmailFieldSpellings(t *testing.T) {
	for _, body := range []string{
		`{"e-mail":"a@b.test"}`,
		`{"eMail":"a@b.test"}`,
		`{"user_e_mail":"a@b.test"}`,
		`{"ｅｍａｉｌ":"a@b.test"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s verdict = %s", body, e.Verdict)
		}
	}
	// Not the email field: mailing / mail alone stay quiet.
	for _, body := range []string{
		`{"mailing_list":true}`,
		`{"mail":"a@b.test"}`,
		`{"e_mailing":true}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/account.css", 200, body),
		}))
		if e.Verdict != VerdictStaticSuffixServed {
			t.Fatalf("body %s verdict = %s, want quiet served", body, e.Verdict)
		}
	}
}
