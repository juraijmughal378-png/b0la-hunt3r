package csrfguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Small-cap spellings render as the plain letters: a
// small-cap method/header must not evade judgement, and a
// small-cap identity twin must not split one identity.
func TestReviewSmallCapSpellings(t *testing.T) {
	smallPost := models.Exchange{
		IdentityLabel: "ᴀlice", Method: "ᴘᴏꜱᴛ", Status: 200,
		URL:             "https://api.example.test/v1/transfer",
		RequestHeaders:  []models.HeaderRecord{hdr("ᴄᴏᴏᴋɪᴇ")},
		ResponseHeaders: []models.HeaderRecord{},
	}
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
		smallPost,
	})
	loud := byVerdict(entries, VerdictNoDefence)
	if len(loud) != 1 || loud[0].Hits != 2 ||
		len(loud[0].Identities) != 1 || loud[0].Identities[0] != "alice" {
		t.Fatalf("small-cap spelling split/evaded: %+v", entries)
	}
}

// Provider secret prefixes beyond the original list must
// not print as identity labels.
func TestReviewSecretPrefixLabels(t *testing.T) {
	for _, label := range []string{
		"whsec_abc123def456", "sk_live_abc123def456",
		"rk_live_abc123def456", "npm_abc123def456",
		"hf_abc123def456",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost(label, "https://api.example.test/v1/transfer", 200),
		})
		if len(entries) != 1 || strings.Contains(entries[0].Detail(), label) ||
			strings.Contains(strings.Join(entries[0].Identities, ","), label) {
			t.Fatalf("secret label %q leaked: %+v", label, entries)
		}
	}
	// Positive control: ordinary label still prints.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
	})
	if len(entries) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("positive control: %+v", entries)
	}
}

// A homograph host is a different origin: its SameSite
// posture must not defend the Latin host. Punycode and
// unicode spellings of one host are the same origin.
func TestReviewHostOriginIdentity(t *testing.T) {
	posture := cookiePost("alice", "https://аpi.example.test/v1/transfer", 200)
	posture.ResponseHeaders = []models.HeaderRecord{setCookie(session("lax", true))}
	entries := Analyze([]models.Exchange{
		posture,
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
	})
	if len(byVerdict(entries, VerdictNoDefence)) == 0 {
		t.Fatalf("homograph host posture pooled across origins: %+v", entries)
	}
	// Punycode posture governs the unicode spelling.
	posture2 := cookiePost("alice", "https://xn--bcher-kva.example.test/v1/transfer", 200)
	posture2.ResponseHeaders = []models.HeaderRecord{setCookie(session("lax", true))}
	entries = Analyze([]models.Exchange{
		posture2,
		cookiePost("alice", "https://bücher.example.test/v1/transfer", 200),
	})
	if len(byVerdict(entries, VerdictNoDefence)) != 0 {
		t.Fatalf("punycode/unicode origin split: %+v", entries)
	}
}

// Hand-built Detail must not inflate via duplicate
// statuses.
func TestReviewDetailDuplicateStatuses(t *testing.T) {
	d := Entry{Verdict: VerdictNoDefence, Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200, 200, 200}}.Detail()
	if strings.Count(d, "200") != 1 {
		t.Fatalf("duplicate statuses inflated Detail: %s", d)
	}
}
