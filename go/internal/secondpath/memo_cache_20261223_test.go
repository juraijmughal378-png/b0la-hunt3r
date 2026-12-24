package secondpath

import (
	"strings"
	"testing"
)

// Adversarial review 2026-12-23: a collection segment or
// query key can itself be a token/email/ID value;
// sensitiveNameCache must not retain it verbatim as a
// process-lifetime key.
func TestSensitiveNameCacheDoesNotRetainSecretKeys(t *testing.T) {
	for _, name := range []string{
		"Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
		"alice@example.com",
		"550e8400-e29b-41d4-a716-446655440000",
		"507f1f77bcf86cd799439011",
		strings.Repeat("collection", 64),
	} {
		_ = isSensitiveName(name)
		if _, ok := sensitiveNameCache.Load(name); ok {
			t.Errorf("sensitiveNameCache retained %q verbatim", name)
		}
	}
	if !isSensitiveName("session_token") || isSensitiveName("orders") {
		t.Fatal("sensitive-name verdicts changed")
	}
	if sensitiveNameCacheSize.Load() < sensitiveNameCacheCap {
		if _, ok := sensitiveNameCache.Load("session_token"); !ok {
			t.Fatal("ordinary name not memoised; perf fix lost")
		}
	}
}
