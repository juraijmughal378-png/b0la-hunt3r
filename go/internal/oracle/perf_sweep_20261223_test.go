package oracle

import "testing"

// Perf sweep 2026-12-23: valueMatcher now caches the
// needle's email-shape verdicts instead of re-running
// emailShape per haystack. The boundary semantics must
// be unchanged: an email needle matches only as a whole
// mailbox, a non-email needle as a plain substring, and
// the lowercased needle is judged on its own shape.
func TestPerfSweepValueMatcherEmailBoundary(t *testing.T) {
	m := newControlMatcher("alice@lab.local")
	if !m.email || !m.lowerEmail {
		t.Fatalf("email verdicts not cached: %+v", m)
	}
	if !m.contains(`{"email":"alice@lab.local"}`) {
		t.Error("whole mailbox not matched")
	}
	if m.contains(`{"email":"malice@lab.local"}`) {
		t.Error("mailbox inside a longer local part matched")
	}
	if m.contains(`{"email":"alice@lab.local.evil.test"}`) {
		t.Error("mailbox inside a longer domain matched")
	}
	// Case-folded control spelling still downgrades.
	if !m.controlContains(`{"email":"ALICE@LAB.LOCAL"}`) {
		t.Error("upper-case control mailbox not matched")
	}

	plain := newValueMatcher("b0la-canary-0123456789abcdef0123456789abcdef")
	if plain.email || plain.lowerEmail {
		t.Fatalf("marker needle judged email-shaped: %+v", plain)
	}
	if !plain.contains("prefix b0la-canary-0123456789abcdef0123456789abcdef suffix") {
		t.Error("marker substring not matched")
	}
	if plain.contains("prefix b0la-canary-0123456789abcdef0123456789abcde suffix") {
		t.Error("truncated marker matched")
	}
}
