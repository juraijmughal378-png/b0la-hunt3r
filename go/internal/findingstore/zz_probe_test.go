package findingstore

import (
	"strings"
	"testing"
	"time"
)

func TestZZProbeRegexTiming(t *testing.T) {
	s := strings.Repeat("a", 100000)
	regs := map[string]func(string) string{
		"marker": func(x string) string { return markerRe.ReplaceAllString(x, "X") },
		"pem":    func(x string) string { return pemRe.ReplaceAllString(x, "X") },
		"jwt":    func(x string) string { return jwtRe.ReplaceAllString(x, "X") },
		"bearer": func(x string) string { return bearerRe.ReplaceAllString(x, "X") },
		"kv":     func(x string) string { return kvSecretRe.ReplaceAllString(x, "X") },
		"cookie": func(x string) string { return cookieRe.ReplaceAllString(x, "X") },
		"known":  func(x string) string { return knownTokenRe.ReplaceAllString(x, "X") },
		"email":  func(x string) string { return emailRe.ReplaceAllString(x, "X") },
		"fold":   foldFullwidth,
		"redact": func(x string) string { return redactSecrets(x, true) },
	}
	for name, fn := range regs {
		start := time.Now()
		fn(s)
		t.Logf("%s 100k a: %v", name, time.Since(start))
	}
	s2 := strings.Repeat("segment/", 12500)
	start := time.Now()
	redactSecrets(s2, true)
	t.Logf("redact 100k segment/: %v", time.Since(start))
	s3 := strings.Repeat("b0la-canary-", 8000)
	start = time.Now()
	redactSecrets(s3, true)
	t.Logf("redact repeated prefix: %v", time.Since(start))
}
