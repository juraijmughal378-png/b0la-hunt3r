package downloadguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 9 (2026-12-30): duplicate Content-Type records
// are judged each, as in the sibling guards — which
// duplicate a stack reads is stack-dependent, so a
// clean first record must not hide an attachment-like
// second. Identical duplicates count once, and a
// disposition still covers the response exactly once.
func TestHardening20261230DuplicateContentType(t *testing.T) {
	for _, headers := range [][]models.HeaderRecord{
		{hdr("content-type", "text/html; charset=utf-8"),
			hdr("content-type", "application/zip")},
		{hdr("content-type", "application/zip"),
			hdr("content-type", "text/html; charset=utf-8")},
		{hdr("content-type", "application/zip"),
			hdr("content-type", "application/zip")},
	} {
		entries := Analyze([]models.Exchange{
			withHeaders(page("https://app.example.test/export", "bytes"), headers...),
		})
		e, ok := verdicts(entries)[VerdictAttachmentNoDisposition]
		if !ok || !e.Loud || e.Hits != 1 {
			t.Errorf("headers %v entries = %+v, want one loud attachment hit", headers, entries)
		}
	}
	// Positive control: disposition present over the
	// same duplicate pair stays the quiet covered shape.
	entries := Analyze([]models.Exchange{
		withHeaders(page("https://app.example.test/export", "bytes"),
			hdr("content-type", "text/html; charset=utf-8"),
			hdr("content-type", "application/zip"),
			hdr("content-disposition", "attachment")),
	})
	e, ok := verdicts(entries)[VerdictDispositionPresent]
	if !ok || e.Loud || e.Hits != 1 ||
		strings.Join(e.Shapes, ",") != "disposition:present+archive" {
		t.Errorf("disposition entries = %+v, want quiet present+archive", entries)
	}
	if _, ok := verdicts(entries)[VerdictAttachmentNoDisposition]; ok {
		t.Errorf("disposition entries = %+v, want no loud verdict", entries)
	}
}

// Wave 9 (2026-12-30): an empty identity adds no
// identity, and a token-shaped label (a JWT riding
// after a name) never lands in Identities or Detail,
// matching the sibling guards' secret-shape redaction.
func TestHardening20261230IdentityHygiene(t *testing.T) {
	ex := page("https://app.example.test/files", `<a href="/f.zip" download>x</a>`)
	ex.IdentityLabel = ""
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || len(entries[0].Identities) != 0 {
		t.Errorf("empty identity entries = %+v, want no identities", entries)
	}
	const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payloadpart.signaturepart"
	ex.IdentityLabel = "alice " + jwt
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || strings.Contains(strings.Join(entries[0].Identities, ","), jwt) ||
		strings.Contains(entries[0].Detail(), jwt) {
		t.Errorf("jwt identity leaked: %+v detail %q", entries, entries[0].Detail())
	}
	// Positive control: a plain label still records.
	ex.IdentityLabel = "alice"
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || strings.Join(entries[0].Identities, ",") != "alice" {
		t.Errorf("plain identity entries = %+v, want alice", entries)
	}
}
