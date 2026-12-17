package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave55Ex(id, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method, URL: url, Status: status}
}

func TestWave55IdentityAndMethodPadding(t *testing.T) {
	// Padded spelling of the owner must not fabricate a
	// cross-identity write.
	fams := Analyze([]models.Exchange{
		wave55Ex("alice", "GET", "http://lab/api/docs/9", 200),
		wave55Ex(" alice ", "PUT", "http://lab/api/docs/9", 200),
		wave55Ex("alice\nFAKE", "PATCH", "http://lab/api/docs/9", 200),
	})
	if len(fams) != 1 || fams[0].Verdict != VerdictOwnOnly ||
		len(fams[0].Identities) != 1 || fams[0].Identities[0] != "alice" {
		t.Fatalf("padded owner fabricated cross write: %+v", fams)
	}
	if strings.Contains(fams[0].Detail(), "FAKE") {
		t.Fatalf("identity injected into Detail: %q", fams[0].Detail())
	}
	// Padded method is still the write verb.
	fams = Analyze([]models.Exchange{
		wave55Ex("alice", "GET", "http://lab/api/docs/9", 200),
		wave55Ex("bob", " put ", "http://lab/api/docs/9", 200),
	})
	if len(fams) != 1 || fams[0].Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("padded PUT missed: %+v", fams)
	}
}

func TestWave55ObjectIDSpellings(t *testing.T) {
	for _, pair := range [][2]string{
		{"042", "42"},
		{"507F1F77BCF86CD799439011", "507f1f77bcf86cd799439011"},
		{"550E8400-E29B-41D4-A716-446655440000", "550e8400-e29b-41d4-a716-446655440000"},
	} {
		fams := Analyze([]models.Exchange{
			wave55Ex("alice", "GET", "http://lab/api/docs/"+pair[0], 200),
			wave55Ex("bob", "PUT", "http://lab/api/docs/"+pair[1], 200),
		})
		if len(fams) != 1 || fams[0].Verdict != VerdictCrossWriteSucceeded || fams[0].Objects != 1 {
			t.Fatalf("ID spellings %v split one object: %+v", pair, fams)
		}
	}
}

func TestWave55URLSpellings(t *testing.T) {
	for _, read := range []string{
		"http://lab/api/docs/9;jsessionid=SECRETVALUE",
		"http://lab/api/./docs/9",
		"http://lab/api/x/../docs/9",
		`http://lab\api\docs\9`,
		"http://lab/api/do%0acs/9",
	} {
		write := "http://lab/api/docs/9"
		if strings.Contains(read, "do%0acs") {
			write = read
		}
		fams := Analyze([]models.Exchange{
			wave55Ex("alice", "GET", read, 200),
			wave55Ex("bob", "PUT", write, 200),
		})
		if len(fams) != 1 || fams[0].Verdict != VerdictCrossWriteSucceeded {
			t.Fatalf("URL spelling %q split family: %+v", read, fams)
		}
		if strings.Contains(fams[0].Template, "SECRET") || strings.Contains(fams[0].Detail(), "\n") {
			t.Fatalf("matrix/control leaked: %+v", fams[0])
		}
	}
}

func TestWave55UnlabelledNotCross(t *testing.T) {
	fams := Analyze([]models.Exchange{
		wave55Ex("", "GET", "http://lab/api/docs/9", 200),
		wave55Ex("bob", "PUT", "http://lab/api/docs/9", 200),
		wave55Ex("alice", "GET", "http://lab/api/docs/10", 200),
		wave55Ex("", "PUT", "http://lab/api/docs/10", 200),
	})
	for _, f := range fams {
		if f.Verdict == VerdictCrossWriteSucceeded {
			t.Fatalf("unlabelled touch fabricated cross write: %+v", f)
		}
		for _, id := range f.Identities {
			if id == "" {
				t.Fatalf("empty identity listed: %+v", f)
			}
		}
	}
}

func TestWave55RereadOrderAndVolume(t *testing.T) {
	// Re-read before the cross write does not count; one
	// after does, even with many touches between.
	exchanges := []models.Exchange{
		wave55Ex("alice", "GET", "http://lab/api/docs/9", 200),
		wave55Ex("bob", "PUT", "http://lab/api/docs/9", 200),
	}
	for i := 0; i < 2000; i++ {
		exchanges = append(exchanges, wave55Ex("bob", "GET", "http://lab/api/docs/9", 200))
	}
	fams := Analyze(exchanges)
	if len(fams) != 1 || fams[0].RereadAfterCrossWrite {
		t.Fatalf("writer re-read counted: %+v", fams)
	}
	exchanges = append(exchanges, wave55Ex("alice", "GET", "http://lab/api/docs/9", 200))
	fams = Analyze(exchanges)
	if len(fams) != 1 || !fams[0].RereadAfterCrossWrite {
		t.Fatalf("owner re-read missed: %+v", fams)
	}
}
