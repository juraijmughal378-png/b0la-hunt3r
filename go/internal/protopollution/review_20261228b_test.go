package protopollution

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A JSON document carried in a multipart field value
// reaches the same merge as one in a form field value.
func TestReview28bMultipartValueJSON(t *testing.T) {
	multipart := "--B\r\nContent-Disposition: form-data; name=\"data\"\r\n\r\n" +
		"{\"__proto__\":{\"polluted\":true}}\r\n--B--\r\n"
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: multipart}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Fatalf("multipart value JSON: %+v", entries)
	}
	// Positive control: the word as a JSON string value,
	// not a key, stays quiet.
	benign := "--B\r\nContent-Disposition: form-data; name=\"data\"\r\n\r\n" +
		"{\"note\":\"__proto__\"}\r\n--B--\r\n"
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: benign}})
	if len(entries) != 0 {
		t.Fatalf("multipart value invented: %+v", entries)
	}
}
