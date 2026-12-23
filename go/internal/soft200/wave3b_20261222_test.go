package soft200

import (
	"strings"
	"testing"
)

// Wave 3B hardening (2026-12-22): false-bypass seams in the
// proof paths — a canary substring inside a longer token, a
// duplicate-key body whose parsed form depends on the
// reader's duplicate rule, and a batch pattern attributed
// across two different foreign objects. Plus the mirror
// image: an encoded canary is still leaked proof.

func TestWave3BCanaryInsideLongerTokenIsNotProof(t *testing.T) {
	// "abc12345" is exactly MinCanaryLength, but here it is
	// only a substring of a longer hex/token value — a hash
	// or ID that happens to contain those characters is not
	// the planted marker.
	for _, cross := range []string{
		`{"id":99,"hash":"deadabc12345beefcafe"}`,
		`{"error":"forbidden: deadabc12345beef"}`,
		`{"note":"x_abc12345_y"}`,
	} {
		got := judge(200, ownerBody, 200, cross, "abc12345")
		if got.Verdict == Bypassed {
			t.Fatalf("canary substring inside longer token %s must not prove bypass: %+v", cross, got)
		}
	}
	// The marker as its own token still proves, at string
	// edges and next to punctuation.
	for _, cross := range []string{
		`{"note":"abc12345"}`,
		`{"error":"forbidden: abc12345"}`,
		`{"note":"marker=abc12345; end"}`,
		`abc12345`,
	} {
		got := judge(200, ownerBody, 200, cross, "abc12345")
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Fatalf("standalone canary in %s must prove bypass: %+v", cross, got)
		}
	}
}

func TestWave3BEncodedCanaryIsProof(t *testing.T) {
	// An encoder between the object and the cross identity
	// (percent-encoding in a redirect/echo, HTML entities in
	// a page) must not hide the leaked marker.
	for _, cross := range []string{
		`{"error":"forbidden: canary%2Dabc%2D123"}`,
		`<html><body>denied: canary&#45;abc&#45;123</body></html>`,
		`<html><body>denied: canary&#x2d;abc&#x2d;123</body></html>`,
	} {
		got := judge(200, ownerBody, 200, cross, "canary-abc-123")
		if got.Verdict != Bypassed || got.Rule != RuleCanaryMarker {
			t.Fatalf("encoded canary in %s must prove bypass: %+v", cross, got)
		}
	}
}

func TestWave3BDuplicateKeysAreNotIdenticalProof(t *testing.T) {
	// Last-wins parsing makes the cross body identical to
	// the owner's, but a first-wins reader sees a different
	// note. An ambiguous body is not deterministic proof.
	cross := `{"id":42,"owner":"alice","note":"public note","note":"private diary entry","balance":1234}`
	got := judge(200, ownerBody, 200, cross, "")
	if got.Verdict == Bypassed {
		t.Fatalf("duplicate-key cross body must not prove bypass: %+v", got)
	}
	// Same ambiguity in the baseline.
	owner := `{"id":42,"owner":"alice","note":"public note","note":"private diary entry","balance":1234}`
	got = judge(200, owner, 200, ownerBody, "")
	if got.Verdict == Bypassed {
		t.Fatalf("duplicate-key owner baseline must not prove bypass: %+v", got)
	}
	// Nested duplicates count too, including an escaped
	// spelling of the same key.
	nestedOwner := `{"id":42,"doc":{"note":"private diary entry","owner":"alice"}}`
	nestedCross := `{"id":42,"doc":{"note":"public","note":"private diary entry","owner":"alice"}}`
	got = judge(200, nestedOwner, 200, nestedCross, "")
	if got.Verdict == Bypassed {
		t.Fatalf("nested duplicate-key cross body must not prove bypass: %+v", got)
	}
	escapedCross := "{\"id\":42,\"owner\":\"alice\",\"note\":\"public\",\"\\u006eote\":\"private diary entry\",\"balance\":1234}"
	got = judge(200, ownerBody, 200, escapedCross, "")
	if got.Verdict == Bypassed {
		t.Fatalf("escaped duplicate-key cross body must not prove bypass: %+v", got)
	}
	// The unambiguous identical body still proves.
	got = judge(200, ownerBody, 200, ownerBody, "")
	if got.Verdict != Bypassed || got.Rule != RuleIdenticalBody {
		t.Fatalf("plain identical body must still prove bypass: %+v", got)
	}
}

func TestWave3BBatchFirstOnlyNeedsSameForeignID(t *testing.T) {
	// f1 blocked first + f2 returned later fits per-element
	// enforcement perfectly well (f1 private, f2 shared):
	// attributing first-element-only across two different
	// foreign objects is a false pattern. The leak itself
	// must still be reported.
	got := JudgeBatch([]BatchProbe{
		probe(200, own("o1", ret), foreign("f2", ret)),
		probe(403, foreign("f1", err), own("o1", om)),
	})
	if got.Pattern == PatternFirstElementOnly {
		t.Fatalf("different foreign IDs must not prove first-element-only: %+v", got)
	}
	if got.Pattern != PatternInconclusive || !got.ForeignLeaked {
		t.Fatalf("want inconclusive with leak reported, got %+v", got)
	}
	if !strings.Contains(got.Reason, "same foreign") {
		t.Fatalf("reason must name the missing same-ID probe: %q", got.Reason)
	}
	// Unlabelled (empty-ID) foreign elements cannot be shown
	// to be the same object either.
	got = JudgeBatch([]BatchProbe{
		probe(200, own("o1", ret), foreign("", ret)),
		probe(403, foreign("", err), own("o1", om)),
	})
	if got.Pattern == PatternFirstElementOnly {
		t.Fatalf("empty foreign IDs must not prove first-element-only: %+v", got)
	}
	// The same foreign ID in both positions still proves it,
	// even with other foreign elements riding along.
	got = JudgeBatch([]BatchProbe{
		probe(200, own("o1", ret), foreign("f2", ret), foreign("f1", ret)),
		probe(403, foreign("f1", err), own("o1", om)),
	})
	if got.Pattern != PatternFirstElementOnly {
		t.Fatalf("same foreign ID both positions must prove first-element-only: %+v", got)
	}
}
