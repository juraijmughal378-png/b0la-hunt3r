package protopollution

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Third pass, encoding: single-quoted, unquoted and RFC 5987
// name*= disposition parameters name the same field as
// name="...", but only the double-quoted spelling was read.
func TestReview29cMultipartNameEncodings(t *testing.T) {
	for _, disp := range []string{
		"name='a[__proto__][polluted]'",
		"name=a[__proto__][polluted]",
		"name*=UTF-8''a%5B__proto__%5D%5Bpolluted%5D",
	} {
		body := "--B\r\nContent-Disposition: form-data; " + disp + "\r\n\r\ntrue\r\n--B--\r\n"
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example/merge", Status: 200, RequestBody: body}})
		if len(entries) != 1 || entries[0].Key != KeyProto {
			t.Errorf("%s: %+v", disp, entries)
		}
	}
	// Controls: benign duplicate names and a value mention stay quiet.
	for _, b := range []string{
		"--B\r\nContent-Disposition: form-data; name=\"note\"; name=\"theme\"\r\n\r\n__proto__\r\n--B--\r\n",
		"--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n__proto__\r\n--B--\r\n",
	} {
		if got := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
			URL: "https://app.example/merge", Status: 200, RequestBody: b}}); len(got) != 0 {
			t.Errorf("benign multipart invented: %+v", got)
		}
	}
}
