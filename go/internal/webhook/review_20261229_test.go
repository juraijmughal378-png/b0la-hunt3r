package webhook

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane T: an indexed bracket spelling
// (callback_url[0]=..., the array form PHP/Rails/Express
// parsers produce) canonicalised to the bare index "0",
// so a metadata/internal callback registered that way
// was invisible, and signature[0]=... read as unsigned.
// A numeric bracket is an index into the field, not the
// field name.
func TestReview20261229IndexedBracketCallbackAndSignature(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST",
			"http://h.test/api/webhooks?callback_url[0]=http%3A%2F%2F169.254.169.254%2Flatest",
			201, "", `{}`),
		ex("alice", "POST", "http://h.test/api/hooks", 201,
			"webhook_url[1]=http%3A%2F%2F10.0.0.9%2Fhook", `{}`),
		ex("alice", "POST", "http://h.test/api/notify", 201,
			`{"callback_url[0]":"http://192.168.1.9/hook"}`, `{}`),
	})
	v := verdicts(entries)
	if v[VerdictMetadataCallback] == nil {
		t.Fatalf("indexed metadata callback missed: entries=%+v", entries)
	}
	if e := v[VerdictMetadataCallback]; e.Param != "callback_url" {
		t.Fatalf("metadata param = %q, want callback_url (index is not the name)", e.Param)
	}
	internalHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictInternalCallback {
			internalHits += e.Hits
		}
	}
	if internalHits != 2 {
		t.Fatalf("indexed internal callbacks missed: entries=%+v", entries)
	}
	// An indexed signature field is a signature field:
	// quiet signature-served, never unsigned-looking.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/webhooks/receiver", 200,
			`{"event":"ping","signature[0]":"abc123"}`, `{}`),
	})
	v = verdicts(entries)
	if v[VerdictUnsignedLookingServe] != nil ||
		v[VerdictSignatureFieldServed] == nil {
		t.Fatalf("indexed signature entries=%+v, want signature-field served only", entries)
	}
	// Positive controls: an indexed external callback is
	// the legitimate feature shape (served, not loud),
	// and the plain and nested spellings still register.
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/webhooks", 201,
			`{"callback_url[0]":"https://hooks.example.test/x"}`, `{}`),
		ex("alice", "POST", "http://h.test/api/hooks", 201,
			`{"data[callback_url]":"https://hooks.example.test/y"}`, `{}`),
	})
	servedHits := 0
	for _, e := range entries {
		if e.Verdict == VerdictCallbackServed {
			servedHits += e.Hits
		}
	}
	v = verdicts(entries)
	if v[VerdictMetadataCallback] != nil ||
		v[VerdictInternalCallback] != nil ||
		servedHits != 2 {
		t.Fatalf("external callback controls entries=%+v, want 2 callback-served", entries)
	}
}
