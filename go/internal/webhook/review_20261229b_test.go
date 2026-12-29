package webhook

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AO second pass: a duplicate JSON key is
// parameter pollution — first-wins and last-wins parsers
// disagree about which value registers — so both values
// must be judged. The map-based parse kept only the last
// value, and a metadata callback shadowed by a later
// external duplicate (or a signature shadowed by a later
// empty duplicate) was invisible.
func TestReview20261229bDuplicateJSONKeyFirstValueSeen(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"http://169.254.169.254/latest","callback_url":"https://hooks.example.test/x"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/hooks", 201,
			`{"data":{"webhook_url":"http://10.0.0.9/hook","webhook_url":"https://hooks.example.test/y"}}`, `{}`),
	})
	v := verdicts(entries)
	if v[VerdictMetadataCallback] == nil {
		t.Fatalf("first duplicate metadata callback missed: entries=%+v", entries)
	}
	if v[VerdictInternalCallback] == nil {
		t.Fatalf("nested first duplicate internal callback missed: entries=%+v", entries)
	}
	// A signature carried by the first duplicate is a
	// signature field, even when the last duplicate is
	// empty.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/receiver", 200,
			`{"event":"ping","signature":"abc123","signature":""}`, `{}`),
	})
	v = verdicts(entries)
	if v[VerdictUnsignedLookingServe] != nil ||
		v[VerdictSignatureFieldServed] == nil {
		t.Fatalf("duplicate signature entries=%+v, want signature-field served only", entries)
	}
	// Positive controls: duplicate external callbacks are
	// the legitimate feature shape (served, never loud),
	// and a plain single metadata callback still registers.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"https://hooks.example.test/x","callback_url":"https://hooks.example.test/y"}`, `{}`),
	})
	v = verdicts(entries)
	if v[VerdictMetadataCallback] != nil ||
		v[VerdictInternalCallback] != nil ||
		v[VerdictCallbackServed] == nil {
		t.Fatalf("duplicate external controls entries=%+v, want callback-served only", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url":"http://169.254.169.254/latest"}`, `{}`),
	})
	if verdicts(entries)[VerdictMetadataCallback] == nil {
		t.Fatalf("plain metadata control entries=%+v, want metadata callback", entries)
	}
}
