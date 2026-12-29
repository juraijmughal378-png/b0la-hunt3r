package webhook

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane BG third pass: a stringified JSON
// wrapper — {"payload":"{\"callback_url\":…}"}, the
// double-encoded shape payload/data/variables fields
// carry in real APIs (and payload=<json> in form
// bodies) — hid every field inside it: a metadata
// callback registered that way was invisible, and a
// signature carried that way read as unsigned. A JSON
// document merely quoted under a non-wrapper field
// (message, note) is text, not a wrapper, and stays
// unjudged.
func TestReview20261229cStringifiedJSONWrapper(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"payload":"{\"callback_url\":\"http://169.254.169.254/latest\"}"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/hooks", 201,
			`{"data":"{\"webhook_url\":\"http://10.0.0.9/hook\"}"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/notify", 201,
			`payload=%7B%22callback_url%22%3A%22http%3A%2F%2F192.168.1.9%2Fhook%22%7D`, `{}`),
	})
	v := verdicts(entries)
	if v[VerdictMetadataCallback] == nil {
		t.Fatalf("stringified metadata callback missed: entries=%+v", entries)
	}
	if e := v[VerdictMetadataCallback]; e.Param != "callback_url" {
		t.Fatalf("metadata param = %q, want callback_url", e.Param)
	}
	internalHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictInternalCallback {
			internalHits += e.Hits
		}
	}
	if internalHits != 2 {
		t.Fatalf("stringified internal callbacks missed: entries=%+v", entries)
	}
	// A wrapper nested inside a wrapper unwraps too.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"payload":"{\"data\":\"{\\\"callback_url\\\":\\\"http://169.254.169.254/latest\\\"}\"}"}`, `{}`),
	})
	if verdicts(entries)[VerdictMetadataCallback] == nil {
		t.Fatalf("double-stringified metadata callback missed: entries=%+v", entries)
	}
	// A signature carried inside the wrapper is a
	// signature field, never unsigned-looking.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/receiver", 200,
			`{"payload":"{\"event\":\"ping\",\"signature\":\"abc123\"}"}`, `{}`),
	})
	v = verdicts(entries)
	if v[VerdictUnsignedLookingServe] != nil ||
		v[VerdictSignatureFieldServed] == nil {
		t.Fatalf("stringified signature entries=%+v, want signature-field served only", entries)
	}
	// Positive controls: an external callback inside the
	// wrapper is the legitimate feature shape (served,
	// never loud), and the plain single metadata callback
	// still registers.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"payload":"{\"callback_url\":\"https://hooks.example.test/x\"}"}`, `{}`),
	})
	v = verdicts(entries)
	if v[VerdictMetadataCallback] != nil ||
		v[VerdictInternalCallback] != nil ||
		v[VerdictCallbackServed] == nil {
		t.Fatalf("external stringified control entries=%+v, want callback-served only", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"http://169.254.169.254/latest"}`, `{}`),
	})
	if verdicts(entries)[VerdictMetadataCallback] == nil {
		t.Fatalf("plain metadata control entries=%+v, want metadata callback", entries)
	}
	// Benign lookalikes stay quiet: JSON quoted under a
	// non-wrapper field is text a server stores, not a
	// registration it parses, and a wrapper value that is
	// not JSON at all carries no fields.
	for name, body := range map[string]string{
		"quoted in message": `{"message":"{\"callback_url\":\"http://169.254.169.254/latest\"}"}`,
		"quoted in note":    `{"note":"{\"signature\":\"abc123\"}"}`,
		"wrapper not json":  `{"payload":"callback_url=http://169.254.169.254/latest"}`,
	} {
		entries = Analyze([]models.Exchange{
			ex("alice", "POST", "http://h.test/api/webhooks", 201, body, `{}`),
		})
		v = verdicts(entries)
		if v[VerdictMetadataCallback] != nil ||
			v[VerdictInternalCallback] != nil ||
			v[VerdictCallbackServed] != nil {
			t.Fatalf("%s entries=%+v, want no callback verdict", name, entries)
		}
	}
}
