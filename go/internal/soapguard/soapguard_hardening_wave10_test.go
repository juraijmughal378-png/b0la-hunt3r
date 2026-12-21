package soapguard

// Extra wave10 Z2 hardening: acronym operation names,
// self-closing envelopes, stray '<' bytes, namespace
// declarations vs quoted URIs, duplicate action headers,
// fragment/encoded-slash actions, contradictory
// content-types, format characters in templates, and a
// sensitive operation known only from its response.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// An acronym before the sensitive word is one segment,
// not a letter per segment: URLDelete, SOAPExportData
// and DELETEUser are sensitive, while a marker buried
// inside a longer word still is not.
func TestWave10AcronymSensitiveOperations(t *testing.T) {
	for op, want := range map[string]bool{
		"URLDelete": true, "SOAPExportData": true,
		"XMLAdminPanel": true, "DELETEUser": true,
		"GetURLUser": true, "APIUserDelete": true,
		"UserAPI": true, "GetUsers": true,
		"GetAdministeredDoses": false, "Ping": false,
		"GetURLStatus": false,
	} {
		if got := sensitiveOperation(op); got != want {
			t.Errorf("sensitiveOperation(%q) = %v, want %v (segments %v)",
				op, got, want, nameSegments(op))
		}
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, soapReq("URLDelete", ""), ""),
	})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("URLDelete entries = %+v, want loud", entries)
	}
}

// A self-closing envelope has no body: a sibling Body
// after it is not its operation. A stray '<' that cannot
// start a tag is text and must not blind the scan to the
// envelope after it.
func TestWave10SelfClosingEnvelopeAndStrayLT(t *testing.T) {
	scan := scanEnvelope(`<soap:Envelope/><soap:Body><DeleteUser/></soap:Body>`)
	if !scan.envelope || scan.operation != "" {
		t.Fatalf("self-closing envelope scan = %+v, want envelope, no operation", scan)
	}
	for _, prefix := range []string{"a < b ", "<<", "<3 ", "</> ", "< x> "} {
		body := prefix + soapReq("DeleteUser", "")
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", svc, 200, body, ""),
		})
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
			t.Errorf("prefix %q entries = %+v, want loud", prefix, entries)
		}
	}
}

// Only an xmlns declaration binds a namespace: the SOAP
// or WS-Security URI quoted in an unrelated attribute is
// data. It must neither make a business Envelope SOAP
// surface nor a fake Security count as WS-Security, and
// a URI that merely extends the envelope segment is not
// the envelope namespace.
func TestWave10NamespaceDeclarationOnly(t *testing.T) {
	fake := `<Envelope foo="schemas.xmlsoap.org/soap/envelope"><Body><DeleteUser/></Body></Envelope>`
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, fake, ""),
	}); len(entries) != 0 {
		t.Fatalf("quoted-URI envelope entries = %+v, want none", entries)
	}
	extended := `<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelopeXYZ"><e:Body><DeleteUser/></e:Body></e:Envelope>`
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, extended, ""),
	}); len(entries) != 0 {
		t.Fatalf("extended-URI envelope entries = %+v, want none", entries)
	}
	fakeSec := soapReq("DeleteUser",
		`<soap:Header><x:Security foo="wssecurity"/></soap:Header>`)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, fakeSec, ""),
	})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("quoted-wssecurity entries = %+v, want loud", entries)
	}
	// A real declaration on the Security element itself,
	// single-quoted, still counts.
	realSec := soapReq("DeleteUser",
		`<soap:Header><sec:Security xmlns:sec='http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd'/></soap:Header>`)
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, realSec, ""),
	})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Fatalf("declared WS-Security entries = %+v, want no loud", entries)
	}
	// WSDL vocabulary via a quoted URI alone is not a
	// served WSDL either.
	quoted := `<definitions foo="schemas.xmlsoap.org/wsdl"></definitions>`
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", svc+"?wsdl", 200, "", quoted),
	})
	if _, ok := verdicts(entries)[VerdictWSDLServed]; ok {
		t.Fatalf("quoted-URI WSDL entries = %+v, want no WSDL verdict", entries)
	}
}

// Every recorded duplicate action is judged: a second
// SOAPAction, or an action= on a second content-type,
// naming another operation is a mismatch even when the
// first header names the body operation.
func TestWave10DuplicateActionHeaders(t *testing.T) {
	hdr := func(name, value string) models.HeaderRecord {
		return models.HeaderRecord{Name: name, Present: true, Value: value}
	}
	cases := map[string][]models.HeaderRecord{
		"second soapaction": {
			hdr("soapaction", `"http://x.test/GetUser"`),
			hdr("soapaction", `"http://x.test/DeleteUser"`),
		},
		"second content-type": {
			hdr("content-type", "text/xml"),
			hdr("content-type", `application/soap+xml; action="http://x.test/DeleteUser"`),
		},
		"soapaction plus ct action": {
			hdr("soapaction", `"http://x.test/GetUser"`),
			hdr("content-type", `application/soap+xml; action="http://x.test/DeleteUser"`),
		},
	}
	for name, headers := range cases {
		e := withHeaders(ex("alice", "POST", svc, 200, soapReq("GetUser", ""), ""), headers...)
		entries := Analyze([]models.Exchange{e})
		if _, ok := verdicts(entries)[VerdictActionMismatch]; !ok {
			t.Errorf("%s entries = %+v, want mismatch", name, entries)
		}
	}
	// All duplicates naming the body operation: quiet.
	e := withHeaders(ex("alice", "POST", svc, 200, soapReq("GetUser", ""), ""),
		hdr("soapaction", `"http://x.test/GetUser"`),
		hdr("content-type", `application/soap+xml; action="urn:GetUser"`))
	entries := Analyze([]models.Exchange{e})
	if _, ok := verdicts(entries)[VerdictActionMismatch]; ok {
		t.Fatalf("agreeing duplicates entries = %+v, want no mismatch", entries)
	}
}

// A fragment may carry the operation (svc#DeleteUser) or
// trail it (DeleteUser#section); either naming the body
// operation matches, neither naming it mismatches. An
// encoded slash separates segments once decoded.
func TestWave10ActionFragmentAndEncodedSlash(t *testing.T) {
	for action, want := range map[string]bool{
		"http://x.test/DeleteUser#section":  false,
		"http://x.test/svc#DeleteUser":      false,
		"#DeleteUser":                       false,
		"DeleteUser#":                       false,
		"http://x.test/DeleteOther#section": true,
		"http://x.test/svc#DeleteOther":     true,
		"http://x.test/svc%2FDeleteUser":    false,
		"http://x.test/%2FDeleteUser":       false,
		"http://x.test/svc%2FDeleteOther":   true,
	} {
		if got := actionNamesOtherOperation(action, "DeleteUser"); got != want {
			t.Errorf("actionNamesOtherOperation(%q) = %v, want %v", action, got, want)
		}
	}
}

// Contradictory duplicate response content-types: a JSON
// header must not suppress WSDL/fault shape judgement
// when a SOAP/XML header is recorded too. JSON alone
// still suppresses (wave51).
func TestWave10JSONPlusXMLContentType(t *testing.T) {
	wsdl := `<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><service/></definitions>`
	e := ex("alice", "GET", svc+"?wsdl", 200, "", wsdl)
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
		{Name: "content-type", Present: true, Value: "text/xml"},
	}
	entries := Analyze([]models.Exchange{e})
	if _, ok := verdicts(entries)[VerdictWSDLServed]; !ok {
		t.Fatalf("json+xml WSDL entries = %+v, want WSDL verdict", entries)
	}
}

// Zero-width and bidi format characters never reach a
// template, and a zero-width spelling aggregates with
// the plain one.
func TestWave10TemplateFormatCharacters(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/svc\u200b\u202eadmin", 200, soapReq("GetUser", ""), ""),
		ex("alice", "POST", "https://api.example.test/svcadmin", 200, soapReq("GetUser", ""), ""),
	})
	for _, e := range entries {
		if e.Template != "/svcadmin" || e.Hits != 2 {
			t.Fatalf("entry = %+v, want /svcadmin aggregated x2", e)
		}
		if strings.ContainsAny(e.Template, "\u200b\u202e") {
			t.Fatalf("template carries format characters: %q", e.Template)
		}
	}
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
}

// A sensitive operation known only from its response
// (request envelope recorded without a body operation)
// still served without WS-Security in the request
// header: loud, under the response-derived name.
func TestWave10ResponseOnlySensitiveOperation(t *testing.T) {
	req := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Header/></soap:Envelope>`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, req, soapReq("DeleteUserResponse", "")),
	})
	loud, ok := verdicts(entries)[VerdictNoWSSecurity]
	if !ok || loud.Operation != "DeleteUser" {
		t.Fatalf("entries = %+v, want loud DeleteUser", entries)
	}
	// With WS-Security in the request header it stays quiet.
	header := `<soap:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"/></soap:Header>`
	req = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` + header + `</soap:Envelope>`
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, req, soapReq("DeleteUserResponse", "")),
	})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Fatalf("secured entries = %+v, want no loud", entries)
	}
}

// Attribute tokenisation behind the namespace check:
// unquoted and valueless attributes, spaced '=', and a
// quoted value containing '=' and spaces stay intact;
// the boundary rule admits '/', '#' and entity spellings
// after the envelope marker but not a longer segment.
func TestWave10ParseAttrsAndNamespaceBoundary(t *testing.T) {
	attrs := parseAttrs(` xmlns:soap = "http://schemas.xmlsoap.org/soap/envelope/" flag foo=a=b bar="x = y" /`)
	want := []attribute{
		{"xmlns:soap", "http://schemas.xmlsoap.org/soap/envelope/"},
		{"flag", ""}, {"foo", "a=b"}, {"bar", "x = y"},
	}
	if len(attrs) != len(want) {
		t.Fatalf("parseAttrs = %+v, want %+v", attrs, want)
	}
	for i := range want {
		if attrs[i] != want[i] {
			t.Fatalf("parseAttrs[%d] = %+v, want %+v", i, attrs[i], want[i])
		}
	}
	for value, wantNS := range map[string]bool{
		"http://schemas.xmlsoap.org/soap/envelope":              true,
		"http://schemas.xmlsoap.org/soap/envelope/":             true,
		"http://schemas.xmlsoap.org/soap/envelope#x":            true,
		"http://schemas.xmlsoap.org/soap/envelope&#47;":         true,
		"http://schemas.xmlsoap.org/soap/envelopeXYZ":           false,
		"http://schemas.xmlsoap.org/soap/envelope-2":            false,
		"http://example.test/schemas.xmlsoap.org/soap/envelope": true,
	} {
		if got := soapNamespace(`xmlns:e="` + value + `"`); got != wantNS {
			t.Errorf("soapNamespace(%q) = %v, want %v", value, got, wantNS)
		}
	}
	if soapNamespace(`foo="http://schemas.xmlsoap.org/soap/envelope/"`) {
		t.Error("non-xmlns attribute counted as namespace declaration")
	}
}
