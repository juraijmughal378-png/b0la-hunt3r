package cachedeception

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were parseDeceptionExchange's
// empty-path guard, privateSegmentName's ;-parameter
// and static-suffix strips on non-final segments,
// and privateFieldName's camelCase-boundary flush
// returning true.
func TestEmptyPathIgnored(t *testing.T) {
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test", 200, privateBody),
	}); len(got) != 0 {
		t.Fatalf("empty path = %+v", got)
	}
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "ftp://api.example.test/account.css", 200, privateBody),
	}); len(got) != 0 {
		t.Fatalf("non-http scheme = %+v", got)
	}
}

func TestPrivateSegmentNameStrips(t *testing.T) {
	// A ;-parameter on a non-final segment strips to
	// the private name.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account;v=1/profile.css", 200, privateBody),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf(";-param segment verdict = %s", e.Verdict)
	}
	// A static suffix on a non-final segment strips
	// to the private name.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css/settings.js", 200, privateBody),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf("suffixed segment verdict = %s", e.Verdict)
	}
	// A non-private ;-parameter segment stays ignored.
	// (Note: "profile" is itself a private segment, so
	// the final stem here must be plain "main".)
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/public;v=1/main.css", 200, privateBody),
	}); len(got) != 0 {
		t.Fatalf("public ;-param segment = %+v", got)
	}
}

func TestPrivateFieldNameCamelBoundary(t *testing.T) {
	for _, body := range []string{
		`{"tokenValue":"x"}`,
		`{"emailAddress":"a@b.test"}`,
		`{"balanceDue":1}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/dashboard.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s verdict = %s", body, e.Verdict)
		}
	}
	// A camelCase part that is not private stays out.
	// ("dashboard" is itself a private segment, so the
	// path here must be plain "static".)
	if got := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/static/main.css", 200, `{"tokenized":"x"}`),
	}); len(got) != 0 {
		t.Fatalf("tokenized = %+v", got)
	}
}
