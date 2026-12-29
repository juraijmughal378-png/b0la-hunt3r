package websocket

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a precomposed (NFC) accented letter is the
// same text as its decomposed (NFD) spelling, and the
// fold already drops the combining mark — so "Jose" +
// combining acute groups as "jose", but precomposed
// "José" (U+00E9) stayed a second identity and fabricated
// a cross_identity_served verdict for one person. The
// endpoint twin split the other way: NFC and NFD spellings
// of one path formed two entries, hiding a real
// cross-identity serve. Letters with no canonical
// decomposition (ø, æ) are different letters, not accents,
// and must stay distinct.
func TestWebSocket20261229PrecomposedAccentFoldsLikeDecomposed(t *testing.T) {
	// Same identity, NFC vs NFD: one person, served —
	// never cross-identity.
	e := only(t, Analyze([]models.Exchange{
		ex("Jos\u00e9", "GET", "wss://example.test/ws", 101),
		ex("Jose\u0301", "GET", "wss://example.test/ws", 101),
	}))
	if e.Verdict != VerdictServed || len(e.Identities) != 1 || e.Identities[0] != "jose" {
		t.Errorf("NFC/NFD identity split: %+v, want one served identity jose", e)
	}
	// Precomposed twin of an already-folded spelling:
	// álice groups with alice, as alice+combining does.
	e = only(t, Analyze([]models.Exchange{
		ex("\u00e1lice", "GET", "wss://example.test/ws", 101),
		ex("alice", "GET", "wss://example.test/ws", 101),
	}))
	if e.Verdict != VerdictServed || len(e.Identities) != 1 {
		t.Errorf("precomposed identity split: %+v, want one served identity", e)
	}
	// Greek and Cyrillic precomposed accents fold the
	// same way (ί = ι + tonos, ё = е + diaeresis).
	e = only(t, Analyze([]models.Exchange{
		ex("\u039d\u03af\u03ba\u03bf\u03c2", "GET", "wss://example.test/ws", 101),
		ex("\u039d\u03b9\u0301\u03ba\u03bf\u03c2", "GET", "wss://example.test/ws", 101),
	}))
	if e.Verdict != VerdictServed || len(e.Identities) != 1 {
		t.Errorf("Greek NFC/NFD identity split: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("\u0410\u0440\u0442\u0451\u043c", "GET", "wss://example.test/ws", 101),
		ex("\u0410\u0440\u0442\u0435\u0308\u043c", "GET", "wss://example.test/ws", 101),
	}))
	if e.Verdict != VerdictServed || len(e.Identities) != 1 {
		t.Errorf("Cyrillic NFC/NFD identity split: %+v", e)
	}
	// Same endpoint, NFC vs NFD path, two identities:
	// one entry, and the cross-identity serve is seen.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://example.test/ws/caf\u00e9", 101),
		ex("bob", "GET", "wss://example.test/ws/cafe\u0301", 101),
	}))
	if e.Verdict != VerdictCrossIdentityServed || e.Hits != 2 {
		t.Errorf("NFC/NFD endpoint split: %+v, want one cross_identity_served entry", e)
	}

	// Positive controls: genuinely distinct identities
	// still read cross-identity, distinct paths stay
	// distinct entries, a non-decomposing letter is not
	// folded away, and the token verdict still fires.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://example.test/ws", 101),
		ex("bob", "GET", "wss://example.test/ws", 101),
	}))
	if e.Verdict != VerdictCrossIdentityServed {
		t.Errorf("distinct identities control lost: %+v", e)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "wss://example.test/ws/cafe", 101),
		ex("bob", "GET", "wss://example.test/ws/coffee", 101),
	}); len(entries) != 2 {
		t.Errorf("distinct paths pooled: %+v", entries)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("s\u00f8ren", "GET", "wss://example.test/ws", 101),
		ex("soren", "GET", "wss://example.test/ws", 101),
	}))
	if e.Verdict != VerdictCrossIdentityServed || len(e.Identities) != 2 {
		t.Errorf("ø folded to o, distinct identities pooled: %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://example.test/ws?token=abc123", 101)}))
	if e.Verdict != VerdictTokenInURL {
		t.Errorf("token control lost: %+v", e)
	}
}
