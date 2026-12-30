package referrerleak

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AV wave7 (2026-12-30): credential parameter names
// that carry the sensitive word as a suffix —
// webhook_secret, db_password, x-api-key — leaked exactly
// like the exact spellings already judged (only the token
// suffix was honoured), and the legacy background attribute
// fetches cross-origin like any other subresource.
func TestLaneAVSensitiveParamSuffixesAndBackground(t *testing.T) {
	for _, param := range []string{
		"webhook_secret", "signing_secret", "db_password",
		"confirm_password", "encryption_password", "x-api-key",
		"access_key_id", "secret_access_key", "ssh_key",
		"code_verifier", "saml_assertion", "client_assertion",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET",
				"https://app.example.test/x?"+param+"=value9", reviewBody),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("param %s not loud: %+v", param, entries)
		}
	}
	for _, body := range []string{
		`<body background="https://cdn.example.net/bg.png">`,
		`<table background="https://cdn.example.net/bg.png"></table>`,
		`<td background="https://cdn.example.net/bg.png"></td>`,
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET",
				"https://app.example.test/x?token=value9", body),
		})
		if len(entries) != 1 || !entries[0].Loud {
			t.Errorf("background body %q not loud: %+v", body, entries)
		}
	}
	// Positive controls: token still loud; ordinary and
	// lookalike parameters and a same-origin background
	// stay quiet.
	entries := Analyze([]models.Exchange{
		reviewEx("alice", "GET",
			"https://app.example.test/x?token=value9", reviewBody),
	})
	if len(entries) != 1 || !entries[0].Loud {
		t.Fatalf("positive control lost: %+v", entries)
	}
	for _, param := range []string{
		"page", "tokenizer", "secretary", "passwordless",
		"state", "nonce", "monkey", "author",
	} {
		entries := Analyze([]models.Exchange{
			reviewEx("alice", "GET",
				"https://app.example.test/x?"+param+"=value9", reviewBody),
		})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("ordinary param %s loud: %+v", param, entries)
			}
		}
	}
	entries = Analyze([]models.Exchange{
		reviewEx("alice", "GET", "https://app.example.test/x?token=value9",
			`<body background="/bg.png">`),
	})
	for _, e := range entries {
		if e.Loud {
			t.Errorf("same-origin background loud: %+v", entries)
		}
	}
}
