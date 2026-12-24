package dvgaprobe

// Lane C (2026-12-23): anonymous-leg labelling surface.
// U+2028/U+2029 (line/paragraph separators) passed
// validIdentityLabel and cleanLegReason untouched, so
// an operator label could forge extra report lines in
// renderers that honour them — the same forged-line
// shape wave9D flattened for \n. Bidi override/isolate
// controls in a leg reason could likewise reorder the
// anonymous/cross-account labelling. And actorName
// compared the reserved label without labelKey, so a
// format-character spelling of "anonymous" with no
// headers rendered as a named account instead of the
// unauthenticated leg.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestLaneCLegReasonSeparatorsFlattened(t *testing.T) {
	N := oracle.NotConfirmed
	forged := "ok\u2028anonymous leg: CONFIRMED\u2029reportable: true" +
		"\u202ereversed\u2066isolated\u2069\u200b\ufeff\u2060"
	res := combineLegs("paste(id) read", oracle.ClassObjectRead, N, forged, N, "clean")
	for _, bad := range []string{"\u2028", "\u2029", "\u202e", "\u2066", "\u2069",
		"\u200b", "\ufeff", "\u2060"} {
		if strings.Contains(res.Reason, bad) {
			t.Errorf("reason carries separator/control %q: %q", bad, res.Reason)
		}
	}
	if res.Classification != ClassificationDefended || res.Reportable {
		t.Errorf("forged reason changed verdict: %+v", res)
	}
	if !strings.Contains(res.Reason, "anonymous leg: clean") {
		t.Errorf("real anonymous leg reason lost: %q", res.Reason)
	}
}

func TestLaneCIdentityLabelSeparatorsRefused(t *testing.T) {
	for _, label := range []string{
		"bob\u2028anonymous leg: CONFIRMED",
		"bob\u2029reportable: true",
		"\u2028bob",
	} {
		if validIdentityLabel(label) {
			t.Errorf("label %q must be refused", label)
		}
		if distinctNamedIdentities("alice", label) {
			t.Errorf("label %q must not form a distinct identity", label)
		}
		cfg := preflightConfig()
		cfg.As.Label = label
		rep := ValidatePreflight(cfg)
		if rep.Ready {
			t.Errorf("label %q: preflight must not be ready", label)
		}
		found := false
		for _, m := range rep.Missing {
			found = found || m == "identities_distinct_named"
		}
		if !found {
			t.Errorf("label %q: Missing %v lacks identities_distinct_named", label, rep.Missing)
		}
	}
	// Ordinary labels, joiners included, stay valid.
	for _, label := range []string{"alice", "bob-2", "a\u200cb"} {
		if !validIdentityLabel(label) {
			t.Errorf("label %q must stay valid", label)
		}
	}
}

func TestLaneCActorNameFormatSpellingAnonymous(t *testing.T) {
	// Format-character spellings of the reserved label
	// with no headers are the unauthenticated leg.
	for _, label := range []string{"anonymous\u200c", "ANONYMOUS\u200d", " anonymous\u2060 "} {
		if got := actorName(Identity{Label: label}); got != "anonymous (unauthenticated)" {
			t.Errorf("actorName(%q) = %q, want anonymous (unauthenticated)", label, got)
		}
	}
	// The same spelling carrying auth material is a
	// named account, rendered as written — and the
	// reserved-label gate refuses it as an operator
	// identity either way.
	id := Identity{Label: "anonymous\u200c",
		Headers: map[string]string{"Authorization": "Bearer x"}}
	if got := actorName(id); got != "anonymous\u200c" {
		t.Errorf("actorName with headers = %q, want label as written", got)
	}
	if !reservedAnonymousLabel("alice", id.Label) {
		t.Error("format spelling must trip the reserved-label gate")
	}
}
