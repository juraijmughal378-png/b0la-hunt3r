package bolataxonomy

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Regression tests for the 2026-12-22 security/correctness
// review.

func TestReviewQuoteEscapesAndStaysValidUTF8(t *testing.T) {
	c := Classify(Descriptor{
		Method: "GET", Path: "/a/{id}",
		IdentifierLocation: strings.Repeat("é", 40),
		ActionKind:         "read", PrivilegeDirection: "horizontal",
	})
	for _, reason := range c.Reasons {
		if !utf8.ValidString(reason) {
			t.Fatalf("reason is not valid UTF-8: %q", reason)
		}
	}
	c = Classify(Descriptor{
		Method: "GET", Path: "/a",
		IdentifierLocation: "path", ActionKind: "read",
		PrivilegeDirection: "x\"\nFAKE LOG LINE\x1b[31m",
	})
	joined := strings.Join(c.Reasons, " ")
	if strings.Contains(joined, "\n") || strings.Contains(joined, "\x1b") {
		t.Fatalf("reason carries raw control characters: %q", joined)
	}
	if !strings.Contains(joined, `\n`) {
		t.Fatalf("newline should be escaped in quoted value: %q", joined)
	}
}
