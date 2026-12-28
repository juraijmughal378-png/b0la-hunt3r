package protopollution

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// A JSON document carried in a form field value and a
// multipart field name are the same key surface as a JSON
// body and a query name.
func TestReview28FormValueJSONAndMultipart(t *testing.T) {
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200,
		RequestBody: `data={"__proto__":{"polluted":true}}`}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Fatalf("form-value JSON: %+v", entries)
	}
	multipart := "--B\r\nContent-Disposition: form-data; name=\"a[__proto__][polluted]\"\r\n\r\ntrue\r\n--B--\r\n"
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: multipart}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Fatalf("multipart field: %+v", entries)
	}
	// The word in a multipart value is not a field name.
	quoted := "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n__proto__\r\n--B--\r\n"
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: quoted}})
	if len(entries) != 0 {
		t.Fatalf("multipart value invented: %+v", entries)
	}
}
