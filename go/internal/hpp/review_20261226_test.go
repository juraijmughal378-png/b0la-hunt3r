package hpp

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: math-bold spellings evaded the
// security-param judgement and split identity/method
// grouping (cachepoison folds these; hpp did not).
func TestReviewMathBoldParamIdentityMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?id=1&id=2", 200, ""),
		ex("\U0001d41a\U0001d425\U0001d422\U0001d41c\U0001d41e", "\U0001d406\U0001d404\U0001d413",
			"https://api.example.test/v1/a?\U0001d422\U0001d41d=3&\U0001d422\U0001d41d=4", 200, ""),
	})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 || entries[0].Method != "GET" {
		t.Fatalf("math-bold spelling split/evaded: %+v", entries)
	}
	// A math-bold credential identity must redact, not print.
	entries = Analyze([]models.Exchange{
		ex("\U0001d420\U0001d421\U0001d429_secretvalue123", "GET",
			"https://api.example.test/v1/a?id=1&id=2", 200, ""),
	})
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Identities[0], "{redacted}") {
		t.Fatalf("math-bold secret identity leaked: %+v", entries)
	}
}

// Review 2026-12-26: separator spellings PHP/frameworks
// normalise (space, dot, slash) split the group or
// evaded the security judgement.
func TestReviewSeparatorSpellings(t *testing.T) {
	for _, rawURL := range []string{
		"https://api.example.test/v1/a?user+id=1&user_id=2",
		"https://api.example.test/v1/a?id.=1&id.=2",
		"https://api.example.test/v1/a?user/id=1&user/id=2",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", rawURL, 200, "")})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s: entries=%+v, want one loud", rawURL, entries)
		}
	}
}

// Review 2026-12-26: credential parameter names outside
// the original list stayed quiet inventory.
func TestReviewCredentialParamNamesLoud(t *testing.T) {
	for _, name := range []string{
		"client_secret", "private_key", "passwd", "authorization",
		"cookie", "jwt", "credit_card", "user_password", "access_key",
		"user[token]", "account[owner]", "user[email]",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/a?"+name+"=aaa&"+name+"=bbb", 200, ""),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Fatalf("%s duplicated stayed quiet: %+v", name, entries)
		}
	}
	// Positive control: ordinary name stays quiet.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/a?colour=red&colour=blue", 200, ""),
	})
	if len(entries) != 1 || entries[0].Loud {
		t.Fatalf("colour must stay quiet: %+v", entries)
	}
}

// Review 2026-12-26: a disguised Content-Type header name
// or value evaded body parsing (models lookup is
// ASCII-exact), in both directions.
func TestReviewDisguisedContentType(t *testing.T) {
	// Fullwidth value: a real form body whose shape alone
	// does not infer as a form (a bare flag pair).
	e := ex("alice", "POST", "https://api.example.test/v1/a", 200, "id=1&id=2&flag")
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/x-www-form-urlencoded"},
	}
	// Replace the value with a fullwidth spelling.
	e.RequestHeaders[0].Value = "ａpplication/x-www-form-urlencoded"
	entries := Analyze([]models.Exchange{e})
	if len(entries) != 1 || !entries[0].Loud || entries[0].Source != SourceBody {
		t.Fatalf("fullwidth content-type value evaded body: %+v", entries)
	}
	// Disguised header name declaring text/plain: the
	// form-shaped body must NOT be inferred as a form.
	e2 := ex("alice", "POST", "https://api.example.test/v1/a", 200, "id=1&id=2")
	e2.RequestHeaders = []models.HeaderRecord{
		{Name: "ｃontent-type", Present: true, Value: "text/plain"},
	}
	if entries := Analyze([]models.Exchange{e2}); len(entries) != 0 {
		t.Fatalf("disguised content-type name ignored, body inferred: %+v", entries)
	}
}

// Review 2026-12-26: origin spellings of one host
// (inet_aton loopback, punycode/unicode) split entries,
// so a served shape did not suppress its refused twin.
func TestReviewOriginSpellingsPool(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://127.1/v1/a?id=1&id=2", 403, ""),
		ex("alice", "GET", "https://localhost/v1/a?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://xn--bcher-kva.example.test/v1/a?id=1&id=2", 403, ""),
		ex("alice", "GET", "https://bücher.example.test/v1/a?id=1&id=2", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("origin spellings split (refused twins unsuppressed): %+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictSecurityDuplicated {
			t.Fatalf("unexpected entry: %+v", e)
		}
	}
	// Positive control: genuinely different origins stay apart.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://one.example.test/v1/a?id=1&id=2", 200, ""),
		ex("alice", "GET", "https://two.example.test/v1/a?id=1&id=2", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("distinct origins merged: %+v", entries)
	}
}

// Review 2026-12-26: hand-built Detail inflated counts
// (duplicate identities, negative hits).
func TestReviewDetailCountClamps(t *testing.T) {
	e := Entry{Verdict: VerdictDuplicated, Param: "colour", Source: SourceQuery,
		Hits: -5, Identities: []string{"alice", "alice", "ALICE"},
		Statuses: []int{200}}
	d := e.Detail()
	if strings.Contains(d, "-5") || strings.Count(d, "alice") != 1 {
		t.Fatalf("detail count inflation: %q", d)
	}
}
