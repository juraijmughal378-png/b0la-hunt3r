package zombieapi

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AC (2026-12-23): an explicit Deprecation: false
// (RFC 9745 boolean, "?0" spelling included) states the
// resource is not deprecated; presence-only evidence
// fabricated zombie_deprecated_served from it.
func TestLaneACDeprecationFalseIsNotEvidence(t *testing.T) {
	for _, value := range []string{"false", "False", " false ", "?0"} {
		entries := Analyze([]models.Exchange{
			exHeaders("alice", "GET", "https://api.example.test/v1/things", 200,
				[]models.HeaderRecord{{Name: "Deprecation", Present: true, Value: value}}),
		})
		if len(entries) != 0 {
			t.Errorf("Deprecation: %q flagged: %+v", value, entries)
		}
	}
	// True/date/redacted values remain evidence, and a
	// false beside a true does not cancel the true.
	for _, headers := range [][]models.HeaderRecord{
		{{Name: "Deprecation", Present: true, Value: "true"}},
		{{Name: "Deprecation", Present: true, Value: "?1"}},
		{{Name: "Deprecation", Present: true, Value: "@1735689600"}},
		{{Name: "Deprecation", Present: true}},
		{{Name: "Deprecation", Present: true, Value: "false"},
			{Name: "Deprecation", Present: true, Value: "true"}},
		{{Name: "Sunset", Present: true, Value: "Wed, 11 Nov 2026 23:59:59 GMT"}},
	} {
		entries := Analyze([]models.Exchange{
			exHeaders("alice", "GET", "https://api.example.test/v1/things", 200, headers),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictDeprecatedServed {
			t.Errorf("headers %+v: entries=%+v, want deprecated served", headers, entries)
		}
	}
}

// Lane AC: the newest variant must itself serve. A v2
// seen only refusing (404 probe / 403) beside a served
// v1 fabricated "old version stays live after its
// replacement shipped" with no evidence the replacement
// is deployed.
func TestLaneACOldVersionNeedsNewestServed(t *testing.T) {
	for _, status := range []int{404, 403, 401, 410, 500, 301} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
			ex("alice", "GET", "https://api.example.test/v2/things", status, "{}"),
		})
		if len(entries) != 0 {
			t.Errorf("newest status %d flagged: %+v", status, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/things", 200, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things", 404, "{}"),
		ex("alice", "GET", "https://api.example.test/v2/things", 200, "{}"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed ||
		entries[0].Oldest != "v1" || entries[0].Newest != "v2" {
		t.Fatalf("newest served entries=%+v", entries)
	}
}

// Lane AC: templates printed identifier values shadow
// folds — card/SSN/MAC/date/IP digit groups, 0x-hex,
// ~user, usr_123, id=/user=/email= pairs. They fold to
// {id} now; route lookalikes stay.
func TestLaneACTemplateFoldsIdentifierValues(t *testing.T) {
	folded := []string{
		"4111-1111-1111-1111", "123-45-6789", "aa:bb:cc:dd:ee:ff",
		"2026-12-17", "12:30:45", "192.168.1.1", "0xdeadbeef",
		"~alice", "usr_123", "id=123", "userId=alice",
		"user=alice", "email=alice", "account=12345",
		"customer=alice", "[123456]",
	}
	for _, seg := range folded {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x/"+seg, 200,
				`{"deprecated":true}`),
		})
		if len(entries) != 1 || entries[0].Template != "/x/{id}" {
			t.Errorf("segment %q template=%+v, want /x/{id}", seg, entries)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), seg) {
			t.Errorf("segment %q leaked into Detail: %s", seg, entries[0].Detail())
		}
	}
	kept := []string{
		"en:us", "admin:panel", "1.2.3", "step-1", "utf-8",
		"report.json", "oauth2", "sha256", "page=2", "sort=asc",
	}
	for _, seg := range kept {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/v1/x/"+seg, 200,
				`{"deprecated":true}`),
		})
		if len(entries) != 1 || entries[0].Template != "/x/"+seg {
			t.Errorf("lookalike %q template=%+v, want kept", seg, entries)
		}
	}
	// Sensitive pairs keep their name={redacted} form.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x/token=abc123", 200,
			`{"deprecated":true}`),
	})
	if len(entries) != 1 || entries[0].Template != "/x/token={redacted}" {
		t.Fatalf("sensitive pair template=%+v", entries)
	}
}
