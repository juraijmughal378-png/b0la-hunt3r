package versiondrift

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AC (2026-12-23): asymmetry compared variant
// totals across methods, so a GET success on v1 beside
// a DELETE refusal on v2 — two operations, the refusal
// expected under identical policy — fabricated
// version_asymmetry. The refused and served sides must
// now be the same method.
func TestLaneACAsymmetryNeedsSameMethod(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/docs/9", 200),
		ex("alice", "DELETE", "http://lab/api/v2/docs/9", 403),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("method mismatch verdict=%s, want uniform: %+v", f.Verdict, f)
	}
	// HEAD success proves no GET data either.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "HEAD", "http://lab/api/v1/docs/9", 200),
		ex("alice", "GET", "http://lab/api/v2/docs/9", 403),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("HEAD/GET verdict=%s, want uniform", f.Verdict)
	}
	// Same method still asymmetries, even when the
	// serving variant refused a different method; the
	// Detail must not call it refusal-free overall.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/docs/9", 200),
		ex("alice", "DELETE", "http://lab/api/v1/docs/9", 403),
		ex("alice", "GET", "http://lab/api/v2/docs/9", 403),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("same-method verdict=%s, want asymmetry", f.Verdict)
	}
	if strings.Contains(f.Detail(), "serve with no refusal ever observed") {
		t.Fatalf("detail overclaims refusal-free variant: %s", f.Detail())
	}
	if !strings.Contains(f.Detail(), "no refusal of that method") {
		t.Fatalf("detail missing method scope: %s", f.Detail())
	}
	// A method refused on the serving variant itself is
	// not open for that method.
	f = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/docs/9", 200),
		ex("alice", "GET", "http://lab/api/v1/docs/9", 403),
		ex("alice", "GET", "http://lab/api/v2/docs/9", 403),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("refused-on-both verdict=%s, want uniform", f.Verdict)
	}
}

// Lane AC: templates printed identifier values shadow
// folds — card/SSN/MAC/date/IP digit groups, 0x-hex,
// ~user, usr_123, id=/user=/email= pairs. They fold to
// {id} now; route lookalikes stay.
func TestLaneACTemplateFoldsIdentifierValues(t *testing.T) {
	folded := []string{
		"4111-1111-1111-1111", "123-45-6789", "aa:bb:cc:dd:ee:ff",
		"2026-12-17", "12:30:45", "192.168.1.1", "0xdeadbeef",
		"~alice", "usr_123", "id=123", "userId=alice",
		"user=alice", "email=alice", "account=12345",
		"customer=alice", "[123456]",
	}
	for _, seg := range folded {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/v1/x/"+seg, 200),
			ex("alice", "GET", "http://lab/api/v2/x/"+seg, 403),
		}))
		if f.Template != "/api/x/{id}" {
			t.Errorf("segment %q template=%q, want /api/x/{id}", seg, f.Template)
		}
		if strings.Contains(f.Detail(), seg) {
			t.Errorf("segment %q leaked into Detail: %s", seg, f.Detail())
		}
	}
	kept := []string{
		"en:us", "admin:panel", "1.2.3", "step-1", "utf-8",
		"report.json", "oauth2", "sha256", "page=2", "sort=asc",
	}
	for _, seg := range kept {
		f := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/v1/x/"+seg, 200),
			ex("alice", "GET", "http://lab/api/v2/x/"+seg, 403),
		}))
		if f.Template != "/api/x/"+seg {
			t.Errorf("lookalike %q template=%q, want kept", seg, f.Template)
		}
	}
	// Sensitive pairs keep their name={redacted} form.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v1/x/token=abc123", 200),
		ex("alice", "GET", "http://lab/api/v2/x/token=abc123", 403),
	}))
	if f.Template != "/api/x/token={redacted}" {
		t.Fatalf("sensitive pair template=%q", f.Template)
	}
}
