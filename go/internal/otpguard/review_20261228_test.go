package otpguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-28 wave I: codes submitted as multipart form
// fields or XML elements are submissions exactly like
// form/JSON ones; missing them hides short accepted codes
// and attempt volume.
func TestReview20261228MultipartAndXMLCodes(t *testing.T) {
	multipart := "--BOUNDARY\r\n" +
		"Content-Disposition: form-data; name=\"otp\"\r\n\r\n" +
		"1234\r\n--BOUNDARY--\r\n"
	xml := `<?xml version="1.0"?><request>` +
		`<verification-code>987</verification-code></request>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/2fa",
			RequestBody: multipart},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/verify",
			RequestBody: xml},
	})
	hits := 0
	for _, e := range entries {
		if e.Verdict != VerdictShortCodeAccepted || !e.Loud {
			t.Fatalf("multipart/XML short codes missed: %+v", entries)
		}
		hits += e.Hits
		if strings.Contains(e.Detail(), "1234") ||
			strings.Contains(e.Detail(), "987") {
			t.Fatalf("detail leaks code value: %s", e.Detail())
		}
	}
	if hits != 2 {
		t.Fatalf("hits = %d, want 2: %+v", hits, entries)
	}
	// Attempt volume over multipart counts too.
	xs := []models.Exchange{}
	for i := 0; i < 10; i++ {
		xs = append(xs, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 401,
			URL:         "https://app.example.test/auth/otp/verify",
			RequestBody: multipart,
		})
	}
	if by := verdicts(Analyze(xs)); by[VerdictAttemptVolume].Hits != 10 {
		t.Fatalf("multipart attempt volume missed: %+v", by)
	}
	// Positive controls: ordinary form code still counts;
	// a non-code multipart field on a plain endpoint does not.
	entries = Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://app.example.test/auth/2fa",
			RequestBody: "code=1234"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://app.example.test/profile",
			RequestBody: "--B\r\nContent-Disposition: form-data; " +
				"name=\"note\"\r\n\r\n1234\r\n--B--\r\n"},
	})
	if len(entries) != 1 ||
		entries[0].Verdict != VerdictShortCodeAccepted ||
		entries[0].Hits != 1 {
		t.Fatalf("controls broke: %+v", entries)
	}
}
