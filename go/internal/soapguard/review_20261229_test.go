package soapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: a WS-Security Security header block
// targeted at the SOAP "none" role must not be processed
// by any SOAP node — it is decoration, not security for
// the recipient. Counting it suppressed the loud
// no-WS-Security verdict for a sensitive operation
// served 2xx, so a fake Security block evaded the
// inventory exactly like the foreign-prefix fakes.
func TestReview20261229SecurityRoleNoneIsNotWSSecurity(t *testing.T) {
	mk := func(securityAttrs string) []Entry {
		req := `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">` +
			`<env:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" ` +
			securityAttrs + `/></env:Header>` +
			`<env:Body><DeleteUser xmlns="urn:example"><id>1</id></DeleteUser></env:Body></env:Envelope>`
		return Analyze([]models.Exchange{
			ex("alice", "POST", svc, 200, req, ""),
		})
	}
	for _, attrs := range []string{
		`env:role="http://www.w3.org/2003/05/soap-envelope/role/none"`,
		// Character-reference spelling of the same URI:
		// the XML parser decodes &#47; to '/'.
		`env:role="http://www.w3.org/2003/05/soap-envelope/role&#47;none"`,
	} {
		entries := mk(attrs)
		loud, ok := verdicts(entries)[VerdictNoWSSecurity]
		if !ok || !loud.Loud || loud.Operation != "DeleteUser" {
			t.Errorf("role=none Security (%s) entries = %+v, want loud no-wssecurity",
				attrs, entries)
		}
	}
	// Positive controls: no role, the ultimateReceiver
	// role, and a custom actor URI (which may name this
	// endpoint — unknowable from the recording) all still
	// count as WS-Security present and stay quiet.
	for _, attrs := range []string{
		``,
		`env:role="http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver"`,
		`env:actor="urn:example:gateway"`,
	} {
		entries := mk(attrs)
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
			t.Errorf("Security (%s) entries = %+v, want no loud verdict",
				attrs, entries)
		}
		if _, ok := verdicts(entries)[VerdictOperationServed]; !ok {
			t.Errorf("Security (%s) entries = %+v, want operation inventory",
				attrs, entries)
		}
	}
}
