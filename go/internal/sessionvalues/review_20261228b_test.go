package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (second pass): a file-upload form
// posts multipart/form-data, so its CSRF field rides as a
// multipart part, not a form pair. Substitution only read
// JSON and form pairs, so every multipart replay carried
// the stale token and failed for a reason unrelated to
// authorisation.
func TestReview28MultipartCSRFSubstitution(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(models.Exchange{Method: "GET", URL: "http://lab/form",
		ResponseBody: `<input type="hidden" name="csrf_token" value="fresh-value">` +
			`<input type="hidden" name="_token" value="fresh-laravel">`})

	body := "--B\r\n" +
		"Content-Disposition: form-data; name=\"csrf_token\"\r\n\r\n" +
		"stale-value\r\n" +
		"--B\r\n" +
		"Content-Disposition: form-data; name=\"title\"\r\n\r\n" +
		"hello; csrf_token=stale-value\r\n" +
		"--B\r\n" +
		"Content-Disposition: form-data; name=\"csrf_token\"; filename=\"x.txt\"\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"file-content\r\n" +
		"--B--\r\n"
	out := store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/upload", RequestBody: body})
	if !strings.Contains(out.RequestBody, "\r\nfresh-value\r\n") {
		t.Errorf("multipart csrf_token not substituted: %q", out.RequestBody)
	}
	if strings.Contains(out.RequestBody, "\r\nstale-value\r\n") {
		t.Errorf("stale multipart value survived: %q", out.RequestBody)
	}
	// Controls: an ordinary field's value and a file part
	// that happens to share the field name are untouched.
	if !strings.Contains(out.RequestBody, "hello; csrf_token=stale-value") {
		t.Errorf("ordinary multipart field rewritten: %q", out.RequestBody)
	}
	if !strings.Contains(out.RequestBody, "\r\nfile-content\r\n") {
		t.Errorf("file part rewritten: %q", out.RequestBody)
	}

	// LF-only multipart (some clients) with Laravel's field.
	lf := "--B\nContent-Disposition: form-data; name=\"_token\"\n\n" +
		"stale-laravel\n--B--\n"
	out = store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/upload", RequestBody: lf})
	if !strings.Contains(out.RequestBody, "\nfresh-laravel\n") {
		t.Errorf("LF multipart _token not substituted: %q", out.RequestBody)
	}

	// Negative control: prose mentioning the part shape is
	// not a multipart body and passes through verbatim.
	prose := "note: name=\"csrf_token\" was stale-value here"
	out = store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/upload", RequestBody: prose})
	if out.RequestBody != prose {
		t.Errorf("prose body rewritten: %q", out.RequestBody)
	}
	// Positive control: the form-pair spelling still works.
	out = store.Substitute(models.Exchange{Method: "POST",
		URL: "http://lab/submit", RequestBody: "csrf_token=stale-value"})
	if out.RequestBody != "csrf_token=fresh-value" {
		t.Errorf("form pair no longer substituted: %q", out.RequestBody)
	}
}
