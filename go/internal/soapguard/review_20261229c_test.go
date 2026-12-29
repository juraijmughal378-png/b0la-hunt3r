package soapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29c: the SOAP role/actor attribute only
// targets a header block when it is in the SOAP envelope
// namespace. An unprefixed role=".../role/none" is an
// attribute in no namespace, and x:role bound to a foreign
// URI is some other vocabulary's attribute — neither makes
// the Security block decoration. Judging by local name
// alone let a duplicate fake role attribute beside the
// real one (or a lone fake) erase a genuine WS-Security
// header and fabricate the loud no-WS-Security verdict for
// a sensitive operation that was in fact secured.
func TestReview20261229cFakeRoleAttributeIsNotSOAPRole(t *testing.T) {
	mk := func(securityAttrs string) []Entry {
		req := `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">` +
			`<env:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" ` +
			securityAttrs + `/></env:Header>` +
			`<env:Body><DeleteUser xmlns="urn:example"><id>1</id></DeleteUser></env:Body></env:Envelope>`
		return Analyze([]models.Exchange{
			ex("alice", "POST", svc, 200, req, ""),
		})
	}
	// Fake role spellings: the Security block still counts.
	for _, attrs := range []string{
		`role="http://www.w3.org/2003/05/soap-envelope/role/none"`,
		`x:role="http://www.w3.org/2003/05/soap-envelope/role/none" xmlns:x="urn:example"`,
		// Duplicate role: the real env:role targets the
		// ultimate receiver; the unprefixed namesake is a
		// different attribute and must not override it.
		`env:role="http://www.w3.org/2003/05/soap-envelope/role/ultimateReceiver" role="http://www.w3.org/2003/05/soap-envelope/role/none"`,
		`actor="http://schemas.xmlsoap.org/soap/actor/none"`,
	} {
		entries := mk(attrs)
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
			t.Errorf("fake role Security (%s) entries = %+v, want no loud verdict", attrs, entries)
		}
		if _, ok := verdicts(entries)[VerdictOperationServed]; !ok {
			t.Errorf("fake role Security (%s) entries = %+v, want operation inventory", attrs, entries)
		}
	}
	// Positive controls: a genuine envelope-namespace
	// role=none still makes the block decoration — under
	// the envelope's own prefix and under a custom prefix
	// bound to the envelope namespace on the element.
	for _, attrs := range []string{
		`env:role="http://www.w3.org/2003/05/soap-envelope/role/none"`,
		`s:role="http://www.w3.org/2003/05/soap-envelope/role/none" xmlns:s="http://www.w3.org/2003/05/soap-envelope"`,
	} {
		entries := mk(attrs)
		loud, ok := verdicts(entries)[VerdictNoWSSecurity]
		if !ok || !loud.Loud || loud.Operation != "DeleteUser" {
			t.Errorf("real role=none Security (%s) entries = %+v, want loud no-wssecurity", attrs, entries)
		}
	}
}
