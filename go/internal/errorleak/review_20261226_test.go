package errorleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-7 review (2026-12-26): disguised signatures must
// judge like the plain ones, ID/credential segments must
// not print, and hand-built Detail must not contradict
// its own counts.

func TestReviewDisguisedSignatures(t *testing.T) {
	cases := []struct {
		body     string
		category string
	}{
		{"𝐓𝐫𝐚𝐜𝐞𝐛𝐚𝐜𝐤 (most recent call last):\n  File \"/opt/app/x.py\", line 42", CategoryStackTrace},
		{"Trace\u0301back (most recent call last):", CategoryStackTrace},
		{"ORA-𝟏𝟐𝟑𝟒𝟓: table or view does not exist", CategorySQLError},
		{"error in /etc/php.ini on line 12", CategoryFilePath},
		{"dial tcp 2130706433:5432: connect: connection refused", CategoryInternalHost},
		{"upstream db.internal:5432 unavailable", CategoryInternalHost},
		{"nginx/𝟏.𝟐𝟓.𝟑", CategoryVersionBanner},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, c.body),
		}))
		if e.Categories[c.category] != 1 {
			t.Fatalf("body %q evaded %s: %+v", c.body, c.category, e)
		}
	}
	// Positive control: a generic error stays generic.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/api/x", 500, `{"error":"something went wrong"}`),
	}))
	if e.Verdict != VerdictGeneric {
		t.Fatalf("generic error fabricated leak: %+v", e)
	}
}

func TestReviewDoubleEncodedSignature(t *testing.T) {
	// Double percent-encoding and double HTML entities are
	// still trivially decodable by whoever received them.
	for _, body := range []string{
		"Traceback%2520(most%2520recent%2520call%2520last)",
		"&amp;#84;raceback (most recent call last)",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab/api/x", 500, body),
		}))
		if e.Categories[CategoryStackTrace] != 1 {
			t.Fatalf("body %q evaded stack_trace: %+v", body, e)
		}
	}
}

func TestReviewTemplateSegmentLeaks(t *testing.T) {
	for _, path := range []string{
		"/users/usr_41", "/files/42.json", "/doc-9",
		"/x/sessionKey=hunter2secret", "/x/alice@intranet",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("http://lab"+path, 500, "boom"),
		}))
		for _, leak := range []string{"usr_41", "42.json", "doc-9", "hunter2", "alice@intranet"} {
			if strings.Contains(e.Template, leak) {
				t.Fatalf("%s: template leaked %q: %s", path, leak, e.Template)
			}
		}
	}
	// Ordinary route words survive.
	e := only(t, Analyze([]models.Exchange{
		ex("http://lab/password-reset", 500, "boom"),
	}))
	if e.Template != "/password-reset" {
		t.Fatalf("route word folded: %s", e.Template)
	}
}

func TestReviewDetailHandBuiltHonesty(t *testing.T) {
	// LeakHits beyond ErrorHits / negative counts must not
	// print as recorded fact.
	e := Entry{Template: "/x", Verdict: VerdictLeak, ErrorHits: 2, LeakHits: 99,
		Categories: map[string]int{CategoryStackTrace: 1}}
	if d := e.Detail(); strings.Contains(d, "99") {
		t.Fatalf("detail inflated leak hits: %q", d)
	}
	e = Entry{Template: "/x", Verdict: VerdictLeak, ErrorHits: -5, LeakHits: -1,
		Categories: map[string]int{CategoryStackTrace: 1}}
	if d := e.Detail(); strings.Contains(d, "-5") || strings.Contains(d, "-1") {
		t.Fatalf("detail printed negative counts: %q", d)
	}
	// A generic verdict carrying categories must not claim
	// no leak category matched.
	e = Entry{Template: "/x", Verdict: VerdictGeneric, ErrorHits: 3,
		Categories: map[string]int{CategoryStackTrace: 2}}
	if d := e.Detail(); strings.Contains(d, "no leak category matched") {
		t.Fatalf("generic detail contradicted categories: %q", d)
	}
	// Positive controls: genuine entries render as before.
	e = Entry{Template: "/x", Verdict: VerdictLeak, ErrorHits: 4, LeakHits: 1,
		Categories: map[string]int{CategoryStackTrace: 1}}
	if d := e.Detail(); !strings.Contains(d, "stack_trace") ||
		!strings.Contains(d, "1 of 4") {
		t.Fatalf("genuine leak detail broken: %q", d)
	}
	e = Entry{Template: "/x", Verdict: VerdictGeneric, ErrorHits: 3}
	if d := e.Detail(); !strings.Contains(d, "no leak category matched") {
		t.Fatalf("genuine generic detail broken: %q", d)
	}
}
