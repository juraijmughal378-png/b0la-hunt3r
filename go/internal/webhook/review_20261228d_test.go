package webhook

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28d: status_callback / progress_callback
// (Twilio), fallback_url and ipn_url (PayPal) are real
// server-callback registration fields, but were not in
// callbackParams — an internal destination in one read as
// an unsigned-looking receiver payload instead of the
// SSRF-via-webhook shape. Redirect fields (return_url,
// success_url) are not callbacks and stay non-internal.
func TestReview20261228dCallbackFieldNames(t *testing.T) {
	for _, field := range []string{
		"status_callback", "progress_callback",
		"fallback_url", "ipn_url",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/webhooks", 201,
				`{"`+field+`":"http://127.0.0.1/hook"}`, `{}`),
		})
		if verdicts(entries)[VerdictInternalCallback] == nil {
			t.Errorf("field %s internal destination not internal: %+v", field, entries)
		}
	}
	// Positive controls: an external destination in a new
	// field is the quiet feature shape, and the classic
	// callback_url still judges internal.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/webhooks", 201,
			`{"status_callback":"https://hooks.example.test/hook"}`, `{}`),
	})
	if verdicts(entries)[VerdictCallbackServed] == nil ||
		verdicts(entries)[VerdictInternalCallback] != nil {
		t.Errorf("external status_callback not external-quiet: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/webhooks", 201,
			`{"callback_url":"http://127.0.0.1/hook"}`, `{}`),
	})
	if verdicts(entries)[VerdictInternalCallback] == nil {
		t.Errorf("callback_url control lost: %+v", entries)
	}
	for _, field := range []string{"return_url", "success_url"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/webhooks", 201,
				`{"`+field+`":"http://127.0.0.1/hook"}`, `{}`),
		})
		if verdicts(entries)[VerdictInternalCallback] != nil ||
			verdicts(entries)[VerdictMetadataCallback] != nil {
			t.Errorf("redirect field %s judged callback: %+v", field, entries)
		}
	}
}
