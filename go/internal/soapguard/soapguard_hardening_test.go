package soapguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 4 (2026-12-16): adversarial FP/TP shapes.

// A Security element that is not WS-Security (foreign
// prefix, no WS-Security namespace anywhere) is payload,
// not protection, and must not suppress the loud verdict.
// A custom prefix bound to the WS-Security namespace on
// the envelope still counts.
func TestHardeningSecurityNamespace(t *testing.T) {
	fake := `<soap:Header><x:Security>none</x:Security></soap:Header>`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, soapReq("DeleteUser", fake), ""),
	})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("fake Security entries = %+v, want no-wssecurity loud", entries)
	}
	real := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" ` +
		`xmlns:sec="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">` +
		`<soap:Header><sec:Security><sec:UsernameToken/></sec:Security></soap:Header>` +
		`<soap:Body><DeleteUser/></soap:Body></soap:Envelope>`
	entries = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, real, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Fatalf("custom-prefix WS-Security entries = %+v, want no loud", entries)
	}
}

// A foreign-prefixed Envelope with no SOAP namespace is a
// business document, not SOAP surface. A custom prefix
// bound to a SOAP namespace is. Unicode operation names
// are valid XML and must not abort the scan.
func TestHardeningEnvelopeNamespaceAndUnicode(t *testing.T) {
	foreign := `<invoice:Envelope><invoice:Body><DeleteUser/></invoice:Body></invoice:Envelope>`
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, foreign, ""),
	}); len(entries) != 0 {
		t.Fatalf("foreign envelope entries = %+v, want none", entries)
	}
	custom := `<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope">` +
		`<e:Body><DeleteUser/></e:Body></e:Envelope>`
	entries := Analyze([]models.Exchange{ex("alice", "POST", svc, 200, custom, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("custom SOAP prefix entries = %+v, want loud", entries)
	}
	uni := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:Body><LöschenUser/></soap:Body></soap:Envelope>`
	entries = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, uni, "")})
	if _, ok := verdicts(entries)[VerdictOperationServed]; !ok {
		t.Fatalf("unicode operation entries = %+v, want inventory", entries)
	}
}

// Fault detail inside CDATA or entity-encoded is still
// fault detail (categories only). Sensitive markers match
// whole name segments: GetAdministeredDoses is not admin,
// GetUsers still is user-shaped.
func TestHardeningFaultAndSensitiveSegments(t *testing.T) {
	wrap := func(inner string) string {
		return `<soap:Envelope><soap:Body><soap:Fault>` + inner +
			`</soap:Fault></soap:Body></soap:Envelope>`
	}
	for _, body := range []string{
		wrap(`<faultstring><![CDATA[SQLException at /var/www/app]]></faultstring>`),
		wrap(`<faultstring>&#83;QLException: duplicate entry</faultstring>`),
	} {
		if cats := faultCategories(body); len(cats) == 0 {
			t.Errorf("body %q cats = %v, want fault categories", body, cats)
		}
	}
	for op, want := range map[string]bool{
		"GetAdministeredDoses": false,
		"GetUsers":             true,
		"DeleteUser":           true,
		"ListPayments":         true,
		"GetWeather":           false,
	} {
		if got := sensitiveOperation(op); got != want {
			t.Errorf("sensitiveOperation(%q) = %v, want %v", op, got, want)
		}
	}
}

// SOAP 1.2 carries the action in the content-type, with no
// SOAPAction header: that alone is SOAP surface. Action
// spellings that name the same operation (trailing slash,
// query, percent-encoding) are not mismatches. A DOCTYPE
// internal subset with quoted brackets must not swallow
// the envelope.
func TestHardeningActionAndDetection(t *testing.T) {
	e := withHeaders(ex("alice", "POST", svc, 200, "", ""),
		models.HeaderRecord{Name: "content-type", Present: true,
			Value: `application/soap+xml; charset=utf-8; action="urn:example:GetUser"`})
	entries := Analyze([]models.Exchange{e})
	if _, ok := verdicts(entries)[VerdictOperationServed]; !ok {
		t.Fatalf("SOAP 1.2 CT-only entries = %+v, want operation inventory", entries)
	}
	for _, action := range []string{
		"urn:example:GetUser/", "https://api.example.test/GetUser?wsdl",
		"urn:example:Get%55ser",
	} {
		if actionNamesOtherOperation(action, "GetUser") {
			t.Errorf("action %q names GetUser, want no mismatch", action)
		}
	}
	body := `<!DOCTYPE doc [ <!ENTITY x "a]b"> ]>` + soapReq("DeleteUser", "")
	entries = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, body, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("doctype entries = %+v, want loud (envelope not swallowed)", entries)
	}
	// Huge body stays bounded (pin): no panic, capped scan.
	huge := strings.Repeat("<x>", 400000) + soapReq("DeleteUser", "")
	_ = Analyze([]models.Exchange{ex("alice", "POST", svc, 200, huge, huge)})
}
