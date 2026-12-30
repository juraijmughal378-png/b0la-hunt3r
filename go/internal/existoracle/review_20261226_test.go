package existoracle

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26 (wave 5): credential/email identity labels,
// body-evidence masking gaps (pwd=, Bearer, IPv6), hand-built
// Detail leaks/guards, origin spelling pooling, and truncated
// templates split by query noise.

func r26Ex(label, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: "GET", URL: url,
		Status: status, ResponseBody: body}
}

func TestReview20261226CredentialAndEmailLabelsRedacted(t *testing.T) {
	got := Analyze([]models.Exchange{
		r26Ex("password=hunter2", "https://api.example.test/orders/1", 403, "denied"),
		r26Ex("alice@localhost", "https://api.example.test/orders/2", 404, "missing"),
		r26Ex("alice", "https://api.example.test/orders/3", 404, "missing"),
	})
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	blob := strings.Join(got[0].Identities, "|")
	if strings.Contains(blob, "hunter2") || strings.Contains(blob, "localhost") {
		t.Fatalf("identities leaked: %q", blob)
	}
	if !strings.Contains(blob, "alice") || !strings.Contains(blob, "{redacted}") {
		t.Fatalf("identities = %q, want alice + redacted", blob)
	}
}

func TestReview20261226BodyEvidenceMaskingGaps(t *testing.T) {
	got := Analyze([]models.Exchange{
		r26Ex("alice", "https://api.example.test/orders/1", 403,
			"denied pwd=huntertwo Bearer abcdefghijklmnop from 2001:db8:85a3::8a2e:370:7334"),
		r26Ex("alice", "https://api.example.test/orders/2", 403,
			"denied pwd=correcthorse Bearer qrstuvwxyzabcdef from 2001:db8:85a3::8a2e:370:9999"),
	})
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	blob := strings.Join(got[0].Bodies403, "|")
	for _, leak := range []string{"huntertwo", "correcthorse",
		"abcdefghijklmnop", "qrstuvwxyzabcdef", "2001:db8"} {
		if strings.Contains(blob, leak) {
			t.Fatalf("evidence leaked %q: %q", leak, blob)
		}
	}
	// Dynamic credential/IP values alone are not a body split.
	if got[0].BodySplit || got[0].Verdict != VerdictNoSplit {
		t.Fatalf("dynamic values fabricated a split: %+v", got[0])
	}
	// Positive control: distinct error-variant words still split.
	got = Analyze([]models.Exchange{
		r26Ex("alice", "https://api.example.test/orders/1", 403, "ERR_OWNER_ONLY"),
		r26Ex("alice", "https://api.example.test/orders/2", 403, "ERR_NOT_FOUND"),
	})
	if len(got) != 1 || !got[0].BodySplit || got[0].Verdict != VerdictBodySplit {
		t.Fatalf("variant words no longer split: %+v", got)
	}
}

func TestReview20261226DetailScrubsAndGuards(t *testing.T) {
	leaky := TemplateAnalysis{
		Template: "GET /api/sk-live-abcdef123456/{id}",
		Verdict:  VerdictStatusSplit, ErrorCount: 2,
	}
	if d := leaky.Detail(); strings.Contains(d, "sk-live") {
		t.Fatalf("hand-built detail leaked: %q", d)
	}
	thin := TemplateAnalysis{
		Template: "GET /api/orders/{id}",
		Verdict:  VerdictStatusSplit, ErrorCount: 1,
	}
	if d := thin.Detail(); strings.Contains(d, "CWE-566") {
		t.Fatalf("one error claimed a status split: %q", d)
	}
	// Positive control: a supported split still explains itself.
	solid := TemplateAnalysis{
		Template: "GET /api/orders/{id}",
		Verdict:  VerdictStatusSplit, ErrorCount: 2,
		Statuses: map[int]int{403: 1, 404: 1},
	}
	if d := solid.Detail(); !strings.Contains(d, "CWE-566") {
		t.Fatalf("supported detail = %q", d)
	}
}

func TestReview20261226OriginSpellingsPool(t *testing.T) {
	pairs := [][2]string{
		{"https://api.example.test:0443/orders/1", "https://api.example.test/orders/2"},
		{"http://[2001:0db8:0000:0000:0000:0000:0000:0001]/orders/1",
			"http://[2001:db8::1]/orders/2"},
		{"http://134744072/orders/1", "http://8.8.8.8/orders/2"},
	}
	for _, pair := range pairs {
		got := Analyze([]models.Exchange{
			r26Ex("alice", pair[0], 403, "denied"),
			r26Ex("alice", pair[1], 404, "missing"),
		})
		if len(got) != 1 || !got[0].StatusSplit {
			t.Fatalf("origin spellings %q / %q split: %+v", pair[0], pair[1], got)
		}
	}
	// Positive control: distinct hosts never pool into a split.
	got := Analyze([]models.Exchange{
		r26Ex("alice", "https://a.example.test/orders/1", 403, "denied"),
		r26Ex("alice", "https://b.example.test/orders/2", 404, "missing"),
	})
	if len(got) != 2 {
		t.Fatalf("distinct origins pooled: %+v", got)
	}
	for _, a := range got {
		if a.StatusSplit {
			t.Fatalf("cross-origin status split fabricated: %+v", a)
		}
	}
}

func TestReview20261226TruncatedTemplateQueryNoise(t *testing.T) {
	long := "https://api.example.test/" +
		strings.Repeat("segmentname/", 60) + "orders/"
	got := Analyze([]models.Exchange{
		r26Ex("alice", long+"1?trace=aaaa", 403, "denied"),
		r26Ex("alice", long+"2?trace=bbbb", 404, "missing"),
	})
	if len(got) != 1 || !got[0].StatusSplit {
		t.Fatalf("truncated template split by query/ID noise: %+v", got)
	}
}
