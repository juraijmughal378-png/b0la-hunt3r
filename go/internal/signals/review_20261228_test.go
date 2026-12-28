package signals

import (
	"strings"
	"testing"
)

// Second-pass review (2026-12-28, wave W): the roll-up
// boundary claimed compound labels match on any
// separator/camel segment, but camelCase labels whose
// sensitive segment is not one of the glued substring
// markers (authToken, mySecret, sessionCookie) were
// folded to one lower-case word before segmenting, so
// a short labelled value reached the roll-up verbatim.
// Plural labels (tokens:, cookies:) missed too. The
// same boundary neutralised claim assignments only in
// the key=value and "key: value" spellings, so the
// glued JSON spelling (isFinding:true,
// severity:critical) presented a signal as a confirmed
// finding. All planted values are synthetic test shapes
// too short to flag on shape alone.

func TestReview20261228CamelAndPluralLabelsRedacted(t *testing.T) {
	for _, in := range []string{
		"authToken: abc12345xyz",
		"sessionToken: abc12345xyz",
		"csrfToken: abc12345xyz",
		"APIToken: abc12345xyz",
		"tokenValue: abc12345xyz",
		"mySecret: hunter2x9",
		"appSecret: hunter2x9",
		"sessionCookie: abc12345xyz",
		"tokens: abc12345xyz",
		"secrets: hunter2x9",
		"cookies: abc12345xyz",
		"sessions: abc12345xyz",
	} {
		got := cleanSignalField("detail " + in + " end")
		for _, secret := range []string{"abc12345xyz", "hunter2x9"} {
			if strings.Contains(got, secret) {
				t.Errorf("cleanSignalField(%q) = %q, leaked %q", in, got, secret)
			}
		}
		if !strings.Contains(got, "{redacted}") {
			t.Errorf("cleanSignalField(%q) = %q, want redaction", in, got)
		}
	}
}

func TestReview20261228GluedColonClaimsNeutralised(t *testing.T) {
	for in, banned := range map[string]string{
		"isFinding:true claimed":     "isFinding:true",
		`{"isFinding":true} claimed`: "true",
		"severity:critical claimed":  "severity:critical",
		"verdict:confirmed claimed":  "verdict:confirmed",
		"status:confirmed claimed":   "status:confirmed",
		"loud:true claimed":          "loud:true",
		"confirmed:yes claimed":      "confirmed:yes",
		"authenticated:true claimed": "authenticated:true",
	} {
		if got := cleanSignalField(in); strings.Contains(got, banned) {
			t.Errorf("cleanSignalField(%q) = %q, still claims %q", in, got, banned)
		}
	}
}

func TestReview20261228PositiveControlsPreserved(t *testing.T) {
	// Counts, names and lookalike prose are not labelled
	// secrets: a sensitive camel segment that does not
	// name the value (tokenCount) and words that merely
	// contain a label spelling (secretary, tokenizer,
	// author) stay byte-identical.
	for _, in := range []string{
		"tokenCount: 123456 observed",
		"sessionCount: 123456 observed",
		"authorName: alice123 observed",
		"secretary: alice123 observed",
		"tokenizer: abc12345 observed",
		"token in URL",
		"password policy checked",
		"severity:high observed",
		"status:observed in response",
		"finding:false claimed",
		"isFinding=false claimed",
		"critical path analysis",
		"GET /api/profile served 200",
	} {
		if got := cleanSignalField(in); got != in {
			t.Errorf("cleanSignalField(%q) = %q, want unchanged", in, got)
		}
	}
	// Already-covered spellings still redact, and a
	// normal signal passes the boundary byte-identical.
	if got := cleanSignalField("password: hunter2x9"); strings.Contains(got, "hunter2x9") {
		t.Errorf("existing labelled redaction regressed: %q", got)
	}
	s := makeSignal("adminpath", "privileged_route_open", "GET /admin", "served", true)
	if s.Module != "adminpath" || s.Verdict != "privileged_route_open" ||
		s.Subject != "GET /admin" || s.Detail != "served" || !s.Loud {
		t.Errorf("normal signal altered: %+v", s)
	}
}
