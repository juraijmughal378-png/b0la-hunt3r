package signals

import (
	"strings"
	"testing"
)

// Adversarial review 2026-12-23: signalWordCache retained
// positive (credential/email) words verbatim as
// process-lifetime keys and distinct tokens could fill
// the cap ahead of template words. Only negative verdicts
// on safe keys are stored now; the context verdict must
// never be memoised under the value alone.
func TestSignalTokenWordDoesNotRetainSecrets(t *testing.T) {
	for _, word := range []string{
		"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
		"alice@example.com",
		"550e8400-e29b-41d4-a716-446655440000",
		strings.Repeat("Ab1", 128), // oversize candidate
	} {
		_ = signalTokenWord(word)
		if _, ok := signalWordCache.Load(word); ok {
			t.Errorf("signalWordCache retained %q verbatim", word)
		}
	}
	if !signalTokenWord("Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789") {
		t.Fatal("token fixture no longer judged token-shaped")
	}
}

func TestSignalTokenWordStillMemoisesOrdinaryWords(t *testing.T) {
	if signalWordCacheSize.Load() >= signalWordCacheCap {
		t.Skip("signalWordCache already full from earlier tests")
	}
	word := "CrossIdentityServedProbe"
	if signalTokenWord(word) {
		t.Fatalf("ordinary word %q judged token-shaped", word)
	}
	if _, ok := signalWordCache.Load(word); !ok {
		t.Fatal("ordinary word not memoised; perf fix lost")
	}
}

// The same value must redact after Bearer and survive in
// plain prose, in either order: a memoised context
// verdict would poison one direction or the other.
func TestContextVerdictNotMemoised(t *testing.T) {
	value := "Abcdef123456"
	if got := redactTokenWords("Bearer " + value); got != "Bearer {redacted}" {
		t.Fatalf("bearer context: got %q", got)
	}
	if got := redactTokenWords("value " + value + " seen"); got != "value "+value+" seen" {
		t.Fatalf("plain prose after bearer: got %q", got)
	}
	if got := redactTokenWords("Bearer " + value); got != "Bearer {redacted}" {
		t.Fatalf("bearer context after plain prose: got %q", got)
	}
}
