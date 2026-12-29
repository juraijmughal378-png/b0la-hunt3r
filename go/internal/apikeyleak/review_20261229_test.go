package apikeyleak

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): distinct-prefix provider
// keys served bare in a response body were missed —
// xAI, Perplexity, Replicate, Supabase, Sentry and
// Google OAuth access tokens, DigitalOcean OAuth /
// refresh tokens, newer GitLab token prefixes and
// Mailgun keys. Values are synthetic shapes only.
func TestReview20261229ProviderKeyShapes(t *testing.T) {
	keys := map[string]string{
		"xai":                 "xai-" + strings.Repeat("Ab1", 16),
		"perplexity":          "pplx-" + strings.Repeat("Ab1", 16),
		"replicate":           "r8_" + strings.Repeat("Ab1", 12),
		"supabase":            "sbp_" + strings.Repeat("ab12", 10),
		"supabaseSecret":      "sb_secret_" + strings.Repeat("Ab1_", 10),
		"sentry":              "sntrys_eyJ" + strings.Repeat("Ab1", 20),
		"googleOAuth":         "ya29." + strings.Repeat("Ab1-_", 12),
		"digitalOceanOAuth":   "doo_v1_" + strings.Repeat("ab12", 16),
		"digitalOceanRefresh": "dor_v1_" + strings.Repeat("ab12", 16),
		"gitlabDeploy":        "gldt-" + strings.Repeat("Ab1-_", 8),
		"gitlabSCIM":          "glsoat-" + strings.Repeat("Ab1-_", 8),
		"mailgun":             "key-" + strings.Repeat("ab12", 8),
	}
	for name, key := range keys {
		got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/me", 200, "",
				`{"value":"`+key+`"}`),
		})
		if len(got) == 0 {
			t.Errorf("%s key served bare: no entry, want key_in_response_body", name)
		}
		for _, e := range got {
			if strings.Contains(e.Endpoint+e.Pattern+e.Verdict, key) {
				t.Errorf("%s: entry echoes the key value: %+v", name, e)
			}
		}
	}
	// Positive controls: short / lookalike values stay quiet.
	for _, body := range []string{
		`{"value":"xai-short"}`,
		`{"value":"r8_short"}`,
		`{"value":"ya29.short"}`,
		`{"value":"key-abc123"}`,
	} {
		if got := Analyze([]models.Exchange{
			ex("alice", "GET", "https://lab.test/api/me", 200, "", body),
		}); len(got) != 0 {
			t.Errorf("lookalike %s flagged: %+v", body, got)
		}
	}
}
