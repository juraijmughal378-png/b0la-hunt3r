package actionlevel

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A read-like head must not launder the write verbs
// gqlpaths already treats as state-changing
// (export/kill, search/toggle, preview/checkout), and
// a plural api-keys collection is credential material
// exactly like api-key.
func TestReview20261229ReadHeadWriteTailAndAPIKeys(t *testing.T) {
	for _, tail := range []string{
		"export/kill", "search/toggle", "preview/checkout",
		"validate/redeem", "fetch/claim", "view/withdraw",
		"list/close", "get/process", "read/rotate",
		"query/book", "export/upload", "search/deny",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200,
				URL: "https://lab.example/documents/9"},
			{IdentityLabel: "bob", Method: "POST", Status: 200,
				URL: "https://lab.example/documents/9/" + tail},
		})
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictCrossWriteSucceeded ||
			entries[0].Writes != 1 {
			t.Fatalf("tail %s: entries = %+v, want cross write success", tail, entries)
		}
	}
	// Positive control: a genuine read tail stays a read.
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://lab.example/documents/9"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://lab.example/documents/9/export/report"},
	})
	if len(entries) != 1 || entries[0].Writes != 0 ||
		entries[0].Verdict != VerdictUnexercised {
		t.Fatalf("read control = %+v, want unexercised", entries)
	}
	// Plural credential collection invents no family.
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://lab.example/api-keys/" + uuid},
		{IdentityLabel: "bob", Method: "DELETE", Status: 200,
			URL: "https://lab.example/api-keys/" + uuid},
	})
	if len(entries) != 0 {
		t.Fatalf("api-keys fabricated a family: %+v", entries)
	}
}
