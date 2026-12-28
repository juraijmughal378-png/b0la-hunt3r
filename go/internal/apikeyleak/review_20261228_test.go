package apikeyleak

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: whole-value encodings (base64/hex)
// of a provider key, webhook/bot credential URL shapes
// beyond Slack, and split spellings from other languages
// (PHP dot concat, adjacent strings, array join, line
// continuation, octal / \U escapes). Fake key-shaped
// values are assembled at runtime from separate parts,
// never written as complete literals.

func review28Has(entries []Entry, verdict, pattern string) bool {
	for _, e := range entries {
		if e.Verdict == verdict && e.Pattern == pattern {
			return true
		}
	}
	return false
}

func TestReview20261228EncodedProviderKey(t *testing.T) {
	key := "ghp_" + strings.Repeat("Q7", 18)
	encodings := map[string]string{
		"base64":          base64.StdEncoding.EncodeToString([]byte(key)),
		"base64url-nopad": base64.RawURLEncoding.EncodeToString([]byte(key)),
		"hex":             hex.EncodeToString([]byte(key)),
		"base64-wrapped": func() string {
			s := base64.StdEncoding.EncodeToString([]byte(key))
			return s[:20] + "\n" + s[20:44] + "\n" + s[44:]
		}(),
	}
	for name, encoded := range encodings {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+encoded+`"}`),
		})
		if !review28Has(entries, VerdictResponseBody, PatternGitHubToken) {
			t.Errorf("%s: entries = %+v, want github token served", name, entries)
		}
		for _, e := range entries {
			if strings.Contains(e.Detail(), key) ||
				strings.Contains(e.Detail(), encoded) ||
				strings.Contains(e.Endpoint, encoded) {
				t.Errorf("%s: detail/endpoint leaks value: %+v %s", name, e, e.Detail())
			}
		}
	}
	// Ownership honesty: encoded send, plain serve to a
	// different identity is cross-identity, not a fresh
	// response-body key; encoded own-echo stays quiet.
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"k":"`+encoded+`"}`, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "",
			`{"k":"`+key+`"}`),
	})
	if !review28Has(entries, VerdictCrossIdentityServed, PatternGitHubToken) {
		t.Errorf("encoded-send/plain-serve = %+v, want cross-identity", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"k":"`+encoded+`"}`, `{"k":"`+key+`"}`),
	})
	if review28Has(entries, VerdictCrossIdentityServed, PatternGitHubToken) ||
		!review28Has(entries, VerdictOwnKeyEcho, PatternGitHubToken) {
		t.Errorf("encoded own-echo = %+v, want own_key_echo only", entries)
	}
	// Labelled opaque secret, encoded send / plain serve.
	opaque := "Mn8Bv7Cx6Za5" + "Lk4Jh3Gf2Ds1Qw"
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/keys", 200,
			`{"api_key":"`+base64.StdEncoding.EncodeToString([]byte(opaque))+`"}`, ""),
		ex("bob", "GET", "https://api.example.test/keys", 200, "",
			`{"api_key":"`+opaque+`"}`),
	})
	if !review28Has(entries, VerdictCrossIdentityServed, PatternLabelledSecret) {
		t.Errorf("labelled encoded-send/plain-serve = %+v, want cross-identity", entries)
	}
	// Positive controls: encodings of benign text, of a
	// placeholder key, and of a one-short lookalike stay
	// quiet.
	for name, plain := range map[string]string{
		"benign":      "hello world, this is a perfectly ordinary sentence",
		"placeholder": "ghp_" + strings.Repeat("example", 5) + "Q",
		"one-short":   "ghp_" + strings.Repeat("Q", 35),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "",
				`{"k":"`+base64.StdEncoding.EncodeToString([]byte(plain))+`"}`),
		})
		if len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228DiscordWebhookAndTelegramBot(t *testing.T) {
	secret := "Xq9W8e7R6t5Y4" + "u3I2o1P0aSdF8gH7jK6lZ3xC5v"
	discord := "https://discord.com/api/webhooks/" +
		"987654321098765432" + "/" + secret
	telegram := "987654321" + ":" + "AA" + strings.Repeat("Q7-", 11)
	for name, tc := range map[string]struct {
		body, secret string
	}{
		"discord":        {`{"hook":"` + discord + `"}`, secret},
		"discordapp":     {`{"hook":"` + strings.Replace(discord, "discord.com", "discordapp.com", 1) + `"}`, secret},
		"discord-canary": {`{"hook":"` + strings.Replace(discord, "discord.com", "canary.discord.com", 1) + `"}`, secret},
		"telegram":       {`{"bot":"` + telegram + `"}`, telegram},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", tc.body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody {
			t.Errorf("%s: entries = %+v, want one served credential", name, entries)
		}
		if len(entries) == 1 && (strings.Contains(entries[0].Detail(), tc.secret) ||
			strings.Contains(entries[0].Endpoint, tc.secret)) {
			t.Errorf("%s: detail/endpoint leaks secret: %+v", name, entries[0])
		}
	}
	// The same shapes riding in a path segment redact.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/x/"+telegram, 200, "",
			`{"k":"`+fakeGitHub+`"}`),
	})
	for _, e := range entries {
		if strings.Contains(e.Endpoint, telegram) || strings.Contains(e.Detail(), telegram) {
			t.Errorf("telegram path segment printed: %+v", e)
		}
	}
	// Positive controls: a Discord invite/channel URL, a
	// short webhook token and a short bot lookalike.
	for name, body := range map[string]string{
		"invite":  `{"u":"https://discord.com/invite/abcdef"}`,
		"channel": `{"u":"https://discord.com/channels/123456789012345678/123456789012345678"}`,
		"short":   `{"hook":"https://discord.com/api/webhooks/987654321098765432/short"}`,
		"botish":  `{"bot":"987654321:AAshort"}`,
		"timeish": `{"t":"12345678:` + strings.Repeat("Q", 20) + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
		})
		if len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228SplitSpellingsOtherLanguages(t *testing.T) {
	tail := strings.Repeat("Q7", 18)
	for name, body := range map[string]string{
		"php dot concat":    `{"k":"ghp_" . "` + tail + `"}`,
		"adjacent strings":  `{"k":"ghp_" "` + tail + `"}`,
		"array join":        `{"k":["ghp_","` + tail + `"].join("")}`,
		"array join single": `{"k":['ghp_','` + tail + `'].join('')}`,
		"line continuation": "{\"k\":\"ghp_\\\n" + tail + "\"}",
		"octal underscore":  `{"k":"ghp\137` + tail + `"}`,
		"python U escape":   `{"k":"ghp\U0000005f` + tail + `"}`,
		"label dot concat":  `{"api_key":"Mn8Bv7Cx6" . "Za5Lk4Jh3Gf2Ds1"}`,
		"label array join":  `{"api_key":["Mn8Bv7Cx6","Za5Lk4Jh3Gf2Ds1"].join("")}`,
		"label adjacent":    `{"api_key":"Mn8Bv7Cx6" "Za5Lk4Jh3Gf2Ds1"}`,
		"label line cont":   "{\"api_key\":\"Mn8Bv7Cx6\\\nZa5Lk4Jh3Gf2Ds1\"}",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictResponseBody {
			t.Errorf("%s: entries = %+v, want one served credential", name, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), tail) {
			t.Errorf("%s: detail leaks value: %s", name, entries[0].Detail())
		}
	}
	// Positive controls: halves that form no key, a join
	// with a separator (not the bare credential), and a
	// labelled array of short placeholders stay quiet.
	for name, body := range map[string]string{
		"benign dot":      `{"k":"hello" . "world, this is ordinary text"}`,
		"join separator":  `{"k":["ghp_","` + tail + `"].join("-")}`,
		"short halves":    `{"k":"ghp_" . "short"}`,
		"labelled shorts": `{"api_keys":["example-one","example-two"]}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/settings", 200, "", body),
		})
		if len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}
