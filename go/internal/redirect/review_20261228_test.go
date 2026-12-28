package redirect

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// With no recorded origin, a protocol-relative or
// backslash value may name the app's own host exactly as
// an absolute value may: it must not be counted external.
func TestReview28UnknownOriginAuthorityShapes(t *testing.T) {
	for _, value := range []string{"//app.example/home", `/\app.example/home`, "https://app.example/home"} {
		entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
			URL: "/login?next=" + url.QueryEscape(value), Status: 302}})
		if len(entries) != 1 || entries[0].Verdict != VerdictRelativeOnly ||
			len(entries[0].ExternalHosts) != 0 || entries[0].ExternalRedirs != 0 {
			t.Fatalf("value %q unknown origin: %+v", value, entries)
		}
		if !strings.Contains(entries[0].Detail(), "origin is unknown") {
			t.Fatalf("detail must state unknown origin: %s", entries[0].Detail())
		}
	}
	// Positive control: known origin, protocol-relative
	// external host still observed.
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example/login?next=" + url.QueryEscape("//evil.example/"), Status: 302}})
	if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
		t.Fatalf("control: %+v", entries)
	}
}

// Deep JSON nesting and a multipart form field carry the
// same redirect parameter as a shallow JSON field.
func TestReview28DeepJSONAndMultipart(t *testing.T) {
	body := `{"next":"//evil.example/"}`
	for i := 0; i < 12; i++ {
		body = `{"a":` + body + `}`
	}
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/login", Status: 302, RequestBody: body}})
	if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
		t.Fatalf("deep JSON: %+v", entries)
	}
	multipart := "--B\r\nContent-Disposition: form-data; name=\"next\"\r\n\r\n//evil.example/\r\n--B--\r\n"
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/login", Status: 302, RequestBody: multipart}})
	if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved ||
		entries[0].Location != LocationBody {
		t.Fatalf("multipart: %+v", entries)
	}
	// A next field quoted inside another field's value is
	// not a field.
	quoted := "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nname=\"next\" //evil.example/\r\n--B--\r\n"
	entries = Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/login", Status: 302, RequestBody: quoted}})
	if len(entries) != 0 {
		t.Fatalf("quoted field invented: %+v", entries)
	}
}
