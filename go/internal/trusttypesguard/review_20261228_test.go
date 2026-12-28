package trusttypesguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// CSP tokenises directives on ASCII whitespace only: a NBSP (or
// vertical tab) glued to a directive name/value makes an unknown
// directive in a browser, so it must neither fabricate the loud
// wildcard verdict nor a quiet enforced shape suppressing absent.
func TestReview20261228NonASCIIWhitespaceDirective(t *testing.T) {
	for name, policy := range map[string]string{
		"nbsp name":       "trusted-types\u00a0*",
		"nbsp value":      "trusted-types *\u00a0app-policy",
		"nbsp require":    "require-trusted-types-for\u00a0'script'",
		"vtab name":       "trusted-types\v*",
		"leading nbsp":    "\u00a0trusted-types *",
		"nbsp in require": "require-trusted-types-for 'script'\u00a0x; trusted-types app",
	} {
		ex := metaPage(policy)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "content-type", Present: true, Value: "text/html"}}
		entries := Analyze([]models.Exchange{ex})
		for _, e := range entries {
			if e.Loud || e.Verdict == VerdictWildcardPolicy ||
				e.Verdict == VerdictEnforced {
				t.Errorf("%s (%q): fabricated verdict: %+v", name, policy, entries)
			}
		}
	}
	// The NBSP require beside a real named list is policy-only,
	// not enforced; the pure NBSP shapes fall through to absent.
	ex := metaPage("require-trusted-types-for\u00a0'script'")
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html"}}
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Verdict != VerdictAbsentOnHTML {
		t.Fatalf("nbsp require entries = %+v, want absent only", entries)
	}
}

// Positive controls: ASCII-whitespace spellings (tab/form-feed
// included) still judge loud wildcard and quiet enforced.
func TestReview20261228PositiveControls(t *testing.T) {
	loud := Analyze([]models.Exchange{metaPage("trusted-types\t*")})
	if e, ok := verdicts(loud)[VerdictWildcardPolicy]; !ok || !e.Loud {
		t.Fatalf("loud control: %+v", loud)
	}
	quiet := Analyze([]models.Exchange{
		metaPage("require-trusted-types-for\f'script'; trusted-types app")})
	if len(quiet) != 1 || quiet[0].Verdict != VerdictEnforced || quiet[0].Loud {
		t.Fatalf("quiet control: %+v", quiet)
	}
}
