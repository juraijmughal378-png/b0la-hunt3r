package recorder

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 2B (allowlist bypass): an allowlisted header
// name does not make its value policy — a hostile peer can
// fill Origin/Cache-Control/Content-Type/Accept with a
// credential pair, a Bearer token, or a raw canary marker,
// and only userinfo was scrubbed before storage/export.
// The value must be scrubbed, while the genuine policy in
// the same value stays readable for verdicts.
func TestWave2BAllowlistedValueSecretSmuggling(t *testing.T) {
	marker := "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef"
	in := []models.HeaderRecord{
		{Name: "Origin", Present: true, Value: "https://127.0.0.1:8888/?refresh_token=REFRESHSECRET"},
		{Name: "Cache-Control", Present: true, Value: "no-store, token=TOKSECRET, " + marker},
		{Name: "Content-Type", Present: true, Value: "application/json; password=PASSSECRET"},
		{Name: "Accept", Present: true, Value: "Bearer BEARERSECRETVALUE"},
		{Name: "Access-Control-Allow-Origin", Present: true, Value: strings.ToUpper(marker)},
		{Name: "Vary", Present: true, Value: "Authorization, Accept-Encoding"},
	}
	out := SanitizeHeaders(in)
	byName := map[string]string{}
	for _, h := range out {
		byName[h.Name] = h.Value
	}
	blob := ""
	for _, v := range byName {
		blob += v + "\n"
	}
	for _, secret := range []string{
		"REFRESHSECRET", "TOKSECRET", "PASSSECRET",
		"BEARERSECRETVALUE", marker, strings.ToUpper(marker),
		"0123456789abcdef",
	} {
		if strings.Contains(blob, secret) {
			t.Errorf("allowlisted value kept %q: %q", secret, blob)
		}
	}
	if !strings.Contains(byName["cache-control"], "no-store") {
		t.Errorf("cache policy lost: %q", byName["cache-control"])
	}
	if !strings.Contains(byName["content-type"], "application/json") {
		t.Errorf("content type lost: %q", byName["content-type"])
	}
	if byName["vary"] != "Authorization, Accept-Encoding" {
		t.Errorf("vary policy mangled: %q", byName["vary"])
	}
	// A non-allowlisted header still loses its value whole.
	out = SanitizeHeaders([]models.HeaderRecord{
		{Name: "X-Api-Key", Present: true, Value: "KEYSECRET"},
	})
	if len(out) != 1 || out[0].Value != "" {
		t.Fatalf("non-allowlisted value survived: %+v", out)
	}
}
