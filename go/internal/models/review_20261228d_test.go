package models

import "testing"

// Review 2026-12-28 (wave AM): the wave AJ joined-marker
// scan in sensitiveHeaderName matches the credential
// marker inside an ordinary longer word — "token" in
// tokenizer, "secret" in secretary — so the benign route
// segment tokenizer=fast folded to {redacted} (the
// cookieprefix wave-41 benign-lookalike case). The marker
// must be a word of its own, not a substring of a
// different English word; credential compounds glued to
// the benign word must still fold.
func TestReview20261228dBenignMarkerWordsKept(t *testing.T) {
	for _, segment := range []string{
		"tokenizer=fast",
		"tokeniser=fast",
		"tokenize=fast",
		"tokenization=fast",
		"tokenizer-mode=fast",
		"tokenizerMode=fast",
		"secretary=alice",
		"secretarial=office",
		"secretariat=office",
		"secretary-general=alice",
		"secretaryGeneral=alice",
		// "session" as a substring of a different word.
		"obsession=notes",
		"possession=notes",
		"sessional=notes",
	} {
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
}

// Positive controls: the exception is a word boundary,
// not a weakening — every credential name shape the
// joined-marker scan was added for still folds, including
// a credential marker glued onto a benign word.
func TestReview20261228dCredentialNamesStillFold(t *testing.T) {
	for _, segment := range []string{
		"token=abc123",
		"access_token=abc123",
		"secretToken=abc123",
		"idToken=abc123",
		"csrfToken=abc123",
		"apiSecret=abc123",
		"client_secret=abc123",
		"sessionCookie=abc123",
		"tokenvalue=abc123",
		"tokenizerToken=abc123",
		"secretaryToken=abc123",
		"tokenizer-secret=abc123",
		"secretary-secret=abc123",
	} {
		if got := FoldPathSegment(segment); got != "{redacted}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {redacted}", segment, got)
		}
	}
	// Header surface shares the rule: a benign-word header
	// stays readable, a credential header does not.
	headers := []HeaderRecord{
		{Name: "tokenizer", Present: true, Value: "fast"},
		{Name: "secretToken", Present: true, Value: "abc123"},
	}
	if v, ok := HeaderValue(headers, "tokenizer"); !ok || v != "fast" {
		t.Errorf("tokenizer header refused: %q %v", v, ok)
	}
	if v, ok := HeaderValue(headers, "secretToken"); ok || v != "" {
		t.Errorf("secretToken header leaked %q", v)
	}
}
