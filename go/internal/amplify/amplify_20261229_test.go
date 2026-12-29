package amplify

import (
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func modelsExchange20261229(body string) models.Exchange {
	return ex("alice", "POST", "https://api.example.test/graphql", 200, body)
}

// Duplicate "operations" form fields are variants of one
// envelope, exactly like duplicate JSON "query" keys:
// parsers disagree on first vs last, so they must be
// judged worst-first. Reading only the first let a benign
// first operations field hide a 10-operation mutation
// batch riding in the second.
func TestDuplicateOperationsFieldWorstFirst20261229(t *testing.T) {
	benign := gqlBody("query { user { id } }")
	batch := batchBody(10, "mutation { verifyOtp }")
	form := "operations=" + url.QueryEscape(benign) +
		"&operations=" + url.QueryEscape(batch)
	entries := Analyze([]models.Exchange{modelsExchange20261229(form)})
	if e := find(entries, VerdictLargeBatch); e == nil || !e.Loud || e.MaxBatch != 10 {
		t.Fatalf("duplicate operations hid the batch: %+v", entries)
	}

	// Multipart form-data carries the same duplicate-field
	// ambiguity (Apollo upload shape).
	multipart := "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n" +
		benign + "\r\n--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n" +
		batch + "\r\n--b--\r\n"
	entries = Analyze([]models.Exchange{modelsExchange20261229(multipart)})
	if e := find(entries, VerdictLargeBatch); e == nil || !e.Loud || e.MaxBatch != 10 {
		t.Fatalf("duplicate multipart operations hid the batch: %+v", entries)
	}

	// Positive controls: a lone benign operations field,
	// and duplicates that are both benign, stay quiet;
	// a lone batch still measures loud.
	for _, body := range []string{
		"operations=" + url.QueryEscape(benign),
		"operations=" + url.QueryEscape(benign) +
			"&operations=" + url.QueryEscape(benign),
	} {
		if entries := Analyze([]models.Exchange{modelsExchange20261229(body)}); len(entries) != 0 {
			t.Fatalf("benign operations invented amplification: %+v", entries)
		}
	}
	entries = Analyze([]models.Exchange{modelsExchange20261229(
		"operations=" + url.QueryEscape(batch))})
	if e := find(entries, VerdictLargeBatch); e == nil || e.MaxBatch != 10 {
		t.Fatalf("lone operations batch lost: %+v", entries)
	}
}
