package soapguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b: character references in a namespace
// declaration value are decoded by the XML parser before
// the namespace is bound, so
// xmlns:sec=".../wssecur&#105;ty-secext-1.0.xsd" binds
// sec to the WS-Security namespace exactly like the plain
// spelling. The raw substring check missed the encoded
// letter, so a real Security header under a custom prefix
// was read as absent and a sensitive operation served 2xx
// drew a false loud no-WS-Security verdict; an encoded
// envelope namespace likewise hid the whole envelope.
func TestReview20261229bEncodedNamespaceURI(t *testing.T) {
	// Custom prefix bound to WS-Security via an encoded URI.
	req := `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">` +
		`<env:Header><sec:Security xmlns:sec="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecur&#105;ty-secext-1.0.xsd"/></env:Header>` +
		`<env:Body><DeleteUser xmlns="urn:example"><id>1</id></DeleteUser></env:Body></env:Envelope>`
	entries := Analyze([]models.Exchange{ex("alice", "POST", svc, 200, req, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Errorf("encoded wssecurity namespace entries = %+v, want no loud verdict", entries)
	}
	if _, ok := verdicts(entries)[VerdictOperationServed]; !ok {
		t.Errorf("encoded wssecurity namespace entries = %+v, want operation inventory", entries)
	}
	// Custom envelope prefix bound via an encoded URI: the
	// envelope, its operation and the missing WS-Security
	// must all be seen.
	req = `<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envel&#111;pe/">` +
		`<e:Body><DeleteUser xmlns="urn:example"><id>1</id></DeleteUser></e:Body></e:Envelope>`
	entries = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, req, "")})
	loud, ok := verdicts(entries)[VerdictNoWSSecurity]
	if !ok || !loud.Loud || loud.Operation != "DeleteUser" {
		t.Errorf("encoded envelope namespace entries = %+v, want loud no-wssecurity", entries)
	}
	// Positive controls: a double-encoded reference binds
	// the literal text "&#105;", not "i", and an encoded
	// foreign namespace is still foreign — both stay loud;
	// the plain WS-Security spelling stays quiet.
	for name, ns := range map[string]string{
		"double-encoded": "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecur&amp;#105;ty-secext-1.0.xsd",
		"foreign":        "urn:example:secur&#105;ty-lookalike",
	} {
		req = `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">` +
			`<env:Header><sec:Security xmlns:sec="` + ns + `"/></env:Header>` +
			`<env:Body><DeleteUser xmlns="urn:example"><id>1</id></DeleteUser></env:Body></env:Envelope>`
		entries = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, req, "")})
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
			t.Errorf("%s namespace entries = %+v, want loud no-wssecurity", name, entries)
		}
	}
	req = `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">` +
		`<env:Header><sec:Security xmlns:sec="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"/></env:Header>` +
		`<env:Body><DeleteUser xmlns="urn:example"><id>1</id></DeleteUser></env:Body></env:Envelope>`
	entries = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, req, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Errorf("plain wssecurity namespace entries = %+v, want no loud verdict", entries)
	}
}
