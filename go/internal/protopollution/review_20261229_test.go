package protopollution

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: a multipart part routinely carries a
// Content-Type header between Content-Disposition and the
// blank line; that extra header must not hide the field
// name or a JSON part value. Likewise the words
// "content-disposition" inside a JSON body must not divert
// the body away from the JSON key walk.
func TestReview29MultipartExtraHeaderAndJSONWord(t *testing.T) {
	multipart := "--B\r\nContent-Disposition: form-data; name=\"a[__proto__][polluted]\"\r\n" +
		"Content-Type: text/plain\r\n\r\ntrue\r\n--B--\r\n"
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: multipart}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Fatalf("multipart field behind extra header: %+v", entries)
	}

	jsonPart := "--B\r\nContent-Disposition: form-data; name=\"data\"\r\n" +
		"Content-Type: application/json\r\n\r\n" +
		`{"__proto__":{"polluted":true}}` + "\r\n--B--\r\n"
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: jsonPart}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Fatalf("multipart JSON value behind extra header: %+v", entries)
	}

	jsonBody := `{"note":"content-disposition","__proto__":{"polluted":true}}`
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: jsonBody}})
	if len(entries) != 1 || entries[0].Key != KeyProto {
		t.Fatalf("JSON body mentioning content-disposition: %+v", entries)
	}

	// Positive controls: the word alone, in a JSON value or
	// a multipart value behind an extra header, stays quiet.
	benignJSON := `{"note":"content-disposition __proto__"}`
	if entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: benignJSON}}); len(entries) != 0 {
		t.Fatalf("benign JSON value invented: %+v", entries)
	}
	benignPart := "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n" +
		"Content-Type: text/plain\r\n\r\n__proto__\r\n--B--\r\n"
	if entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/merge", Status: 200, RequestBody: benignPart}}); len(entries) != 0 {
		t.Fatalf("benign multipart value invented: %+v", entries)
	}
}
