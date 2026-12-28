package samlguard

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass: the HTTP-Redirect binding
// carries the SAML message raw-DEFLATE compressed, then
// base64. Judging only the inflated bytes' absence filed
// every redirect-binding response quiet as undecodable —
// an unsigned assertion delivered that way never went
// loud, and a signed one was never credited.
func TestReviewRedirectBindingDeflate(t *testing.T) {
	deflate := func(xml string) string {
		var buf bytes.Buffer
		w, err := flate.NewWriter(&buf, flate.DefaultCompression)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(xml)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return base64.StdEncoding.EncodeToString(buf.Bytes())
	}
	acs := func(body string) []Entry {
		return Analyze([]models.Exchange{postACS(body)})
	}
	// Unsigned assertion over the redirect binding is loud.
	entries := acs("SAMLResponse=" + url.QueryEscape(deflate(unsignedXML)))
	if e, ok := verdicts(entries)[VerdictUnsignedAssertionShape]; !ok || !e.Loud {
		t.Errorf("deflated unsigned assertion: got %+v, want loud unsigned", entries)
	}
	// Positive control: deflated signed assertion is the
	// quiet signed shape, not undecodable.
	entries = acs("SAMLResponse=" + url.QueryEscape(deflate(signedXML)))
	if _, ok := verdicts(entries)[VerdictSignedAssertionShape]; !ok {
		t.Errorf("deflated signed assertion: got %+v, want signed shape", entries)
	}
	if _, ok := verdicts(entries)[VerdictUndecodable]; ok {
		t.Errorf("deflated signed assertion also undecodable: %+v", entries)
	}
	// Negative control: deflated non-XML stays quiet
	// undecodable (binary shape), never loud.
	entries = acs("SAMLResponse=" + url.QueryEscape(deflate("not xml at all")))
	if e, ok := verdicts(entries)[VerdictUndecodable]; !ok || e.Loud {
		t.Errorf("deflated non-XML: got %+v, want quiet undecodable", entries)
	}
}
