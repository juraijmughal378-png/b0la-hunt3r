package soapguard

// Wave39 reviewer second pass: namespace bindings must
// bind the element's own prefix, structural envelope
// walk (header order, unclosed inner elements, later
// envelopes), WSDL vocabulary containment, fault
// category union across faults, application/xml surface,
// quote-aware action parameters, sensitive verb forms.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave39WSSE = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"

// A namespace declaration for some other prefix binds
// nothing: a custom-prefixed Envelope beside an unused
// SOAP declaration is not SOAP, an unprefixed Envelope
// beside a prefixed declaration is not SOAP, and a
// Security element whose prefix is unbound (or rebound
// to a foreign URI by an inner scope) is not WS-Security
// and must not suppress the loud verdict. The correctly
// bound spellings still count.
func TestWave39NamespaceBindingMustMatchPrefix(t *testing.T) {
	for name, body := range map[string]string{
		"custom env, other prefix bound": `<e:Envelope xmlns:other="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><DeleteUser/></e:Body></e:Envelope>`,
		"unprefixed env, prefixed ns":    `<Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><Body><DeleteUser/></Body></Envelope>`,
		"prefixed env, default ns only":  `<e:Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><DeleteUser/></e:Body></e:Envelope>`,
	} {
		if entries := Analyze([]models.Exchange{ex("a", "POST", svc, 200, body, "")}); len(entries) != 0 {
			t.Errorf("%s entries = %+v, want none", name, entries)
		}
	}
	// Correctly bound custom prefix and default namespace.
	for name, body := range map[string]string{
		"bound custom":  `<e:Envelope xmlns:e="http://schemas.xmlsoap.org/soap/envelope/"><e:Body><DeleteUser/></e:Body></e:Envelope>`,
		"bound default": `<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><DeleteUser/></Body></Envelope>`,
	} {
		entries := Analyze([]models.Exchange{ex("a", "POST", svc, 200, body, "")})
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
			t.Errorf("%s entries = %+v, want loud", name, entries)
		}
	}
	// Fake Security: prefix unbound, default-namespace
	// mismatch, and inner rebinding shadowing the
	// envelope's real binding all stay loud.
	for name, body := range map[string]string{
		"unbound sec prefix": `<soap:Envelope xmlns:sec="` + wave39WSSE + `"><soap:Header><x:Security/></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
		"unprefixed sec, prefixed ns": `<soap:Envelope xmlns:sec="` + wave39WSSE +
			`"><soap:Header><Security/></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
		"rebound in header": `<soap:Envelope xmlns:sec="` + wave39WSSE +
			`"><soap:Header xmlns:sec="urn:fake"><sec:Security/></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
		"rebound on element": `<soap:Envelope xmlns:sec="` + wave39WSSE +
			`"><soap:Header><sec:Security xmlns:sec="urn:fake"/></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
	} {
		entries := Analyze([]models.Exchange{ex("a", "POST", svc, 200, body, "")})
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
			t.Errorf("%s entries = %+v, want loud (fake Security)", name, entries)
		}
	}
	// Real bindings: on the envelope, on a header wrapper,
	// and as the default namespace.
	for name, body := range map[string]string{
		"bound on envelope": `<soap:Envelope xmlns:sec="` + wave39WSSE + `"><soap:Header><sec:Security/></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
		"bound on wrapper": `<soap:Envelope><soap:Header><w:Wrap xmlns:w="urn:x" xmlns:sec="` + wave39WSSE +
			`"><sec:Security/></w:Wrap></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
		"bound default": `<soap:Envelope><soap:Header><Security xmlns="` + wave39WSSE + `"/></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
	} {
		entries := Analyze([]models.Exchange{ex("a", "POST", svc, 200, body, "")})
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; ok {
			t.Errorf("%s entries = %+v, want no loud", name, entries)
		}
	}
}

// The envelope walk is structural: a Header after the
// Body still carries WS-Security, an unclosed wrapper in
// the Header cannot swallow the Body, a Header/Security
// nested in the Body is payload, and an empty first
// envelope does not hide a later real one.
func TestWave39StructuralEnvelopeWalk(t *testing.T) {
	headerAfterBody := `<soap:Envelope><soap:Body><DeleteUser/></soap:Body><soap:Header><wsse:Security/></soap:Header></soap:Envelope>`
	if scan := scanEnvelope(headerAfterBody); scan.operation != "DeleteUser" || !scan.hasSecurity {
		t.Fatalf("header-after-body scan = %+v, want DeleteUser + security", scan)
	}
	unclosed := `<soap:Envelope><soap:Header><wrap></soap:Header><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`
	if scan := scanEnvelope(unclosed); scan.operation != "DeleteUser" {
		t.Fatalf("unclosed-wrapper scan = %+v, want DeleteUser", scan)
	}
	entries := Analyze([]models.Exchange{ex("a", "POST", svc, 200, unclosed, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("unclosed-wrapper entries = %+v, want loud", entries)
	}
	// Security inside a Header nested in the Body payload
	// is not WS-Security.
	payload := `<soap:Envelope><soap:Body><DeleteUser><soap:Header><wsse:Security/></soap:Header></DeleteUser></soap:Body></soap:Envelope>`
	entries = Analyze([]models.Exchange{ex("a", "POST", svc, 200, payload, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("payload-header entries = %+v, want loud", entries)
	}
	// Empty / self-closing first envelope, real second.
	for name, body := range map[string]string{
		"self-closing first": `<soap:Envelope/><soap:Envelope><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
		"empty first":        `<soap:Envelope></soap:Envelope><soap:Envelope><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`,
	} {
		entries := Analyze([]models.Exchange{ex("a", "POST", svc, 200, body, "")})
		if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
			t.Errorf("%s entries = %+v, want loud from second envelope", name, entries)
		}
	}
	// A first Body child whose name is not recordable does
	// not let a later sibling pose as the operation.
	scan := scanEnvelope(`<soap:Envelope><soap:Body><a123456789abcdef0123456789abcdef/><DeleteUser/></soap:Body></soap:Envelope>`)
	if scan.operation != "" {
		t.Fatalf("token-first-child scan = %+v, want no operation", scan)
	}
}

// WSDL vocabulary counts only inside definitions, and a
// WSDL namespace declaration counts only when bound to
// the definitions element's own prefix/default.
func TestWave39WSDLContainmentAndBinding(t *testing.T) {
	for body, want := range map[string]bool{
		`<root><service/></root><definitions></definitions>`:                false,
		`<service/><definitions><word/></definitions>`:                      false,
		`<definitions><word/></definitions><service/>`:                      false,
		`<x:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"/>`:    false,
		`<definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"/>`:      false,
		`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"/>`: true,
		`<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"/>`:           true,
		`<definitions><service/></definitions>`:                             true,
		`<definitions><wrap><service/></wrap></definitions>`:                true,
	} {
		if got := wsdlShaped(body); got != want {
			t.Errorf("wsdlShaped(%q) = %v, want %v", body, got, want)
		}
	}
}

// Fault categories union across faultstrings and across
// Fault elements; a generic first fault hides nothing.
// Windows paths on any drive letter categorise as path.
func TestWave39FaultUnionAcrossFaults(t *testing.T) {
	body := `<Fault><faultstring>ok</faultstring></Fault>` +
		`<Fault><faultstring>SQLException</faultstring></Fault>`
	if got := strings.Join(faultCategories(body), ","); got != "exception,sql" {
		t.Fatalf("second-fault categories = %q, want exception,sql", got)
	}
	body = `<Fault><faultstring>Exception</faultstring>` +
		`<faultstring>SQLException at /home/x</faultstring></Fault>`
	if got := strings.Join(faultCategories(body), ","); got != "exception,sql,path" {
		t.Fatalf("union categories = %q, want exception,sql,path", got)
	}
	for _, text := range []string{
		`failed opening D:\inetpub\app.php`,
		`failed opening e:\sites\app.php`,
		`open /srv/app/config failed`,
	} {
		body = `<Fault><faultstring>` + text + `</faultstring></Fault>`
		if got := faultCategories(body); len(got) != 1 || got[0] != "path" {
			t.Errorf("faultCategories(%q) = %v, want [path]", text, got)
		}
	}
}

// application/xml (and other +xml types) with a
// SOAPAction is SOAP surface, and a WSDL served as
// application/xml is not suppressed by a contradictory
// JSON header. Generic XML without an action is not.
func TestWave39ApplicationXMLSurface(t *testing.T) {
	hdr := func(name, value string) models.HeaderRecord {
		return models.HeaderRecord{Name: name, Present: true, Value: value}
	}
	e := withHeaders(ex("a", "POST", svc, 200, `<DeleteUser/>`, ""),
		hdr("content-type", "application/xml"),
		hdr("soapaction", `"urn:DeleteUser"`))
	entries := Analyze([]models.Exchange{e})
	if _, ok := verdicts(entries)[VerdictOperationServed]; !ok {
		t.Fatalf("application/xml entries = %+v, want operation served", entries)
	}
	e = withHeaders(ex("a", "POST", svc, 200, `<DeleteUser/>`, ""),
		hdr("content-type", "application/vnd.example+xml"),
		hdr("soapaction", `"urn:DeleteUser"`))
	if entries := Analyze([]models.Exchange{e}); len(entries) == 0 {
		t.Fatal("+xml entries = none, want operation served")
	}
	// No action: generic XML alone is not SOAP surface.
	e = withHeaders(ex("a", "POST", svc, 200, `<DeleteUser/>`, ""),
		hdr("content-type", "application/xml"))
	if entries := Analyze([]models.Exchange{e}); len(entries) != 0 {
		t.Fatalf("bare application/xml entries = %+v, want none", entries)
	}
	// WSDL as application/xml beside a JSON duplicate.
	e = ex("a", "GET", svc+"?wsdl", 200, "",
		`<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"><service/></definitions>`)
	e.ResponseHeaders = []models.HeaderRecord{
		hdr("content-type", "application/json"),
		hdr("content-type", "application/xml"),
	}
	entries = Analyze([]models.Exchange{e})
	if _, ok := verdicts(entries)[VerdictWSDLServed]; !ok {
		t.Fatalf("json+application/xml WSDL entries = %+v, want WSDL verdict", entries)
	}
}

// A quoted action parameter containing ';' is recorded
// whole, not truncated at the semicolon inside quotes.
func TestWave39QuotedActionParameter(t *testing.T) {
	headers := []models.HeaderRecord{{Name: "content-type", Present: true,
		Value: `application/soap+xml; action="urn:DeleteUser;v=2"; charset=utf-8`}}
	actions := recordedActions(headers)
	if len(actions) != 1 || actions[0] != `"urn:DeleteUser;v=2"` {
		t.Fatalf("recordedActions = %q, want whole quoted action", actions)
	}
	e := withHeaders(ex("a", "POST", svc, 200, soapReq("DeleteUser", ""), ""), headers...)
	entries := Analyze([]models.Exchange{e})
	if _, ok := verdicts(entries)[VerdictActionMismatch]; ok {
		t.Fatalf("quoted-semicolon action entries = %+v, want no mismatch", entries)
	}
	if got := splitContentTypeParams(`text/xml; a="x;y"; b="z\";w"`); len(got) != 3 {
		t.Fatalf("splitContentTypeParams = %q, want 3 parts", got)
	}
}

// Sensitive markers match their verb inflections, not
// just the bare/plural forms; longer words containing a
// marker still do not match.
func TestWave39SensitiveVerbForms(t *testing.T) {
	for op, want := range map[string]bool{
		"ExportingData": true, "DataExported": true,
		"TransferringFunds": true, "FundsTransferred": true,
		"DeletingAccount": true, "AccountDeleted": true,
		"PaymentsList": true, "AdminsPanel": true,
		"GetAdministeredDoses": false, "CheckUsername": false,
		"AdministeringDoses": false, "Ping": false,
	} {
		if got := sensitiveOperation(op); got != want {
			t.Errorf("sensitiveOperation(%q) = %v, want %v", op, got, want)
		}
	}
	entries := Analyze([]models.Exchange{
		ex("a", "POST", svc, 200, soapReq("ExportingData", ""), ""),
	})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("ExportingData entries = %+v, want loud", entries)
	}
}
