package soapguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func soapReq(operation, header string) string {
	return `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		header +
		`<soap:Body><` + operation + ` xmlns="urn:example"><id>SECRET-VALUE-1</id></` + operation + `></soap:Body></soap:Envelope>`
}

func ex(identity, method, url string, status int, reqBody, respBody string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: reqBody, ResponseBody: respBody}
}

func withHeaders(e models.Exchange, headers ...models.HeaderRecord) models.Exchange {
	e.RequestHeaders = headers
	return e
}

func verdicts(entries []Entry) map[string]Entry {
	seen := map[string]Entry{}
	for _, e := range entries {
		seen[e.Verdict] = e
	}
	return seen
}

const svc = "https://api.example.test/services/UserService"

func TestSensitiveOperationNoWSSecurityLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, soapReq("DeleteUser", ""), soapReq("DeleteUserResponse", "")),
	})
	seen := verdicts(entries)
	loud, ok := seen[VerdictNoWSSecurity]
	if !ok || !loud.Loud || loud.Operation != "DeleteUser" {
		t.Fatalf("entries=%+v", entries)
	}
	if _, ok := seen[VerdictOperationServed]; !ok {
		t.Fatalf("operation inventory missing: %+v", entries)
	}
	// Loud sorts first.
	if entries[0].Verdict != VerdictNoWSSecurity {
		t.Fatalf("loud must sort first: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), "SECRET-VALUE-1") {
			t.Fatalf("detail leaked body value: %s", e.Detail())
		}
	}
}

func TestWSSecurityPresentNotLoud(t *testing.T) {
	header := `<soap:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"><wsse:UsernameToken><wsse:Username>alice</wsse:Username></wsse:UsernameToken></wsse:Security></soap:Header>`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, soapReq("TransferPayment", header), ""),
	})
	seen := verdicts(entries)
	if _, ok := seen[VerdictNoWSSecurity]; ok {
		t.Fatalf("WS-Security present must not flag loud: %+v", entries)
	}
	if _, ok := seen[VerdictOperationServed]; !ok {
		t.Fatalf("inventory missing: %+v", entries)
	}
}

func TestSecurityInBodyIsPayloadNotWSSecurity(t *testing.T) {
	body := `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"><env:Body><ExportData><Security>none</Security></ExportData></env:Body></env:Envelope>`
	entries := Analyze([]models.Exchange{ex("alice", "POST", svc, 200, body, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("payload Security must not count: %+v", entries)
	}
}

func TestNonSensitiveNoSecurityQuietOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, soapReq("GetWeather", ""), ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOperationServed || entries[0].Loud {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestSensitiveMarkers(t *testing.T) {
	for _, op := range []string{"AdminReset", "deleteRecord", "ExportAll", "TransferFunds", "MakePayment", "GetUser"} {
		if !sensitiveOperation(op) {
			t.Errorf("%s should be sensitive", op)
		}
	}
	for _, op := range []string{"GetWeather", "Ping", "ListProducts", ""} {
		if sensitiveOperation(op) {
			t.Errorf("%s should not be sensitive", op)
		}
	}
}

func TestRefusedSensitiveNotLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 403, soapReq("DeleteUser", ""), ""),
	})
	if len(entries) != 0 {
		t.Fatalf("refused operation is not served: %+v", entries)
	}
}

const wsdlDoc = `<?xml version="1.0"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:tns="urn:example" name="UserService"><wsdl:types/><wsdl:message name="GetUserRequest"/><wsdl:portType name="UserPort"><wsdl:operation name="GetUser"/></wsdl:portType><wsdl:binding name="UserBinding" type="tns:UserPort"/><wsdl:service name="UserService"/></wsdl:definitions>`

func TestWSDLServedLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", svc+"?wsdl", 200, "", wsdlDoc),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictWSDLServed || !entries[0].Loud {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestWSDLQueryWithoutWSDLBodyNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", svc+"?wsdl", 200, "", `<html><body>not a wsdl</body></html>`),
		ex("alice", "GET", svc+"?WSDL=1", 404, "", wsdlDoc),
	})
	if len(entries) != 0 {
		t.Fatalf("?wsdl alone / refused WSDL must not flag: %+v", entries)
	}
}

func TestWSDLBodyWithoutQueryFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", svc+".wsdl", 200, "", wsdlDoc),
	})
	if _, ok := verdicts(entries)[VerdictWSDLServed]; !ok {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestDefinitionsAloneNotWSDL(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", svc+"?wsdl", 200, "", `<definitions><word>hello</word></definitions>`),
	})
	if len(entries) != 0 {
		t.Fatalf("bare definitions is not WSDL-shaped: %+v", entries)
	}
}

func TestActionMismatchRecordedValue(t *testing.T) {
	e := withHeaders(
		ex("alice", "POST", svc, 200, soapReq("DeleteUser", ""), ""),
		models.HeaderRecord{Name: "soapaction", Present: true, Value: `"urn:example/GetWeather"`},
		models.HeaderRecord{Name: "content-type", Present: true, Value: "text/xml; charset=utf-8"},
	)
	entries := Analyze([]models.Exchange{e})
	mismatch, ok := verdicts(entries)[VerdictActionMismatch]
	if !ok || !mismatch.Loud || mismatch.Operation != "DeleteUser" {
		t.Fatalf("entries=%+v", entries)
	}
	if strings.Contains(mismatch.Detail(), "GetWeather") {
		t.Fatalf("detail must not echo the action value: %s", mismatch.Detail())
	}
}

func TestActionMatchingNoMismatch(t *testing.T) {
	for _, action := range []string{`"urn:example/DeleteUser"`, "DeleteUser", "urn:DeleteUser", `"http://example.test/svc#deleteuser"`, `""`, `"*"`} {
		e := withHeaders(
			ex("alice", "POST", svc, 200, soapReq("DeleteUser", ""), ""),
			models.HeaderRecord{Name: "soapaction", Present: true, Value: action},
		)
		if _, ok := verdicts(Analyze([]models.Exchange{e}))[VerdictActionMismatch]; ok {
			t.Errorf("action %q must not mismatch", action)
		}
	}
}

func TestActionRedactedUnjudgeable(t *testing.T) {
	// The real-recording shape: SOAPAction present, value
	// redacted by the recorder allowlist. No judgement.
	e := withHeaders(
		ex("alice", "POST", svc, 200, soapReq("DeleteUser", ""), ""),
		models.HeaderRecord{Name: "soapaction", Present: true},
		models.HeaderRecord{Name: "content-type", Present: true, Value: "text/xml"},
	)
	if _, ok := verdicts(Analyze([]models.Exchange{e}))[VerdictActionMismatch]; ok {
		t.Fatalf("redacted SOAPAction must be skipped")
	}
}

func TestActionFromContentTypeParam(t *testing.T) {
	e := withHeaders(
		ex("alice", "POST", svc, 200, soapReq("DeleteUser", ""), ""),
		models.HeaderRecord{Name: "content-type", Present: true,
			Value: `application/soap+xml; charset=utf-8; action="urn:example/GetWeather"`},
	)
	if _, ok := verdicts(Analyze([]models.Exchange{e}))[VerdictActionMismatch]; !ok {
		t.Fatalf("SOAP 1.2 action= mismatch must flag")
	}
}

func TestFaultDetailCategoriesOnly(t *testing.T) {
	resp := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultcode>soap:Server</faultcode><faultstring>java.sql.SQLException: duplicate entry at com.example.UserDao.delete(UserDao.java:42) in /var/www/app SECRET-FAULT-TEXT</faultstring></soap:Fault></soap:Body></soap:Envelope>`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 500, soapReq("DeleteUser", ""), resp),
	})
	fault, ok := verdicts(entries)[VerdictFaultDetail]
	if !ok || fault.Loud || fault.Operation != "DeleteUser" {
		t.Fatalf("entries=%+v", entries)
	}
	joined := strings.Join(fault.FaultCategories, ",")
	for _, want := range []string{"exception", "sql", "stack", "path"} {
		if !strings.Contains(joined, want) {
			t.Errorf("categories %q missing %q", joined, want)
		}
	}
	if strings.Contains(fault.Detail(), "SECRET-FAULT-TEXT") ||
		strings.Contains(fault.Detail(), "UserDao") {
		t.Fatalf("detail leaked fault text: %s", fault.Detail())
	}
}

func TestGenericFaultNotFlagged(t *testing.T) {
	resp := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultstring>Invalid request</faultstring></soap:Fault></soap:Body></soap:Envelope>`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 500, soapReq("GetWeather", ""), resp),
	})
	if len(entries) != 0 {
		t.Fatalf("generic fault must not flag: %+v", entries)
	}
}

func TestSOAP12FaultReasonText(t *testing.T) {
	resp := `<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope"><env:Body><env:Fault><env:Reason><env:Text xml:lang="en">Internal error</env:Text><env:Text xml:lang="fr">NullPointerException at org.example.Svc.run</env:Text></env:Reason></env:Fault></env:Body></env:Envelope>`
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 500, soapReq("GetWeather", ""), resp),
	})
	fault, ok := verdicts(entries)[VerdictFaultDetail]
	if !ok || len(fault.FaultCategories) == 0 {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestContentTypeDetectionWithoutEnvelope(t *testing.T) {
	e := withHeaders(
		ex("alice", "POST", svc, 200, `<notsoap/>`, `<ok/>`),
		models.HeaderRecord{Name: "content-type", Present: true, Value: "application/soap+xml"},
		models.HeaderRecord{Name: "soapaction", Present: true},
	)
	entries := Analyze([]models.Exchange{e})
	if len(entries) != 1 || entries[0].Verdict != VerdictOperationServed || entries[0].Operation != "" {
		t.Fatalf("entries=%+v", entries)
	}
	// text/xml without SOAPAction is just XML, not SOAP.
	e2 := withHeaders(
		ex("alice", "POST", svc, 200, `<notsoap/>`, `<ok/>`),
		models.HeaderRecord{Name: "content-type", Present: true, Value: "text/xml"},
	)
	if entries := Analyze([]models.Exchange{e2}); len(entries) != 0 {
		t.Fatalf("text/xml alone must not detect: %+v", entries)
	}
}

func TestResponseOnlyEnvelopeInventoriesOperation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, "", soapReq("GetWeatherResponse", "")),
	})
	if len(entries) != 1 || entries[0].Operation != "GetWeather" {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestUnprefixedEnvelopeNeedsSOAPNamespace(t *testing.T) {
	plain := `<Envelope><Body><DeleteUser/></Body></Envelope>`
	if entries := Analyze([]models.Exchange{ex("alice", "POST", svc, 200, plain, "")}); len(entries) != 0 {
		t.Fatalf("unprefixed non-SOAP Envelope must not detect: %+v", entries)
	}
	ns := `<Envelope xmlns="http://schemas.xmlsoap.org/soap/envelope/"><Body><DeleteUser/></Body></Envelope>`
	entries := Analyze([]models.Exchange{ex("alice", "POST", svc, 200, ns, "")})
	if _, ok := verdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestEnvelopeInCommentOrCDATANotDetected(t *testing.T) {
	for _, body := range []string{
		`<!-- <soap:Envelope><soap:Body><DeleteUser/></soap:Body></soap:Envelope> --><html/>`,
		`<doc><![CDATA[<soap:Envelope><soap:Body><DeleteUser/></soap:Body>]]></doc>`,
		`<?xml version="1.0"?><!DOCTYPE doc [ <!ENTITY x "y"> ]><doc/>`,
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "POST", svc, 200, body, "")}); len(entries) != 0 {
			t.Fatalf("quoted markup must not detect: %q -> %+v", body, entries)
		}
	}
}

func TestAggregationAndTemplateFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "post", "https://api.example.test/services/12345/UserService?token=SECRET", 200, soapReq("GetUser", ""), ""),
		ex("alice", "POST", "https://api.example.test/services/67890/UserService", 201, soapReq("GetUser", ""), ""),
	})
	seen := verdicts(entries)
	op := seen[VerdictOperationServed]
	if op.Hits != 2 || op.Template != "/services/{id}/UserService" || op.Method != "POST" {
		t.Fatalf("entry=%+v", op)
	}
	if strings.Join(op.Identities, ",") != "alice,bob" ||
		len(op.Statuses) != 2 || op.Statuses[0] != 200 || op.Statuses[1] != 201 {
		t.Fatalf("identities/statuses wrong: %+v", op)
	}
	if strings.Contains(op.Detail(), "SECRET") {
		t.Fatalf("detail leaked query value: %s", op.Detail())
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/b", 200, soapReq("GetWeather", ""), ""),
		ex("alice", "POST", "https://api.example.test/a", 200, soapReq("DeleteUser", ""), ""),
		ex("alice", "GET", "https://api.example.test/a?wsdl", 200, "", wsdlDoc),
	})
	if len(entries) != 4 {
		t.Fatalf("entries=%+v", entries)
	}
	// Loud first (template /a: GET wsdl before POST
	// no-wssecurity by method), then quiet.
	want := []string{VerdictWSDLServed, VerdictNoWSSecurity, VerdictOperationServed, VerdictOperationServed}
	for i, w := range want {
		if entries[i].Verdict != w {
			t.Fatalf("order[%d]=%s want %s (%+v)", i, entries[i].Verdict, w, entries)
		}
	}
}

func TestEmptyAndNonSOAP(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/users", 200, "", `{"users":[]}`),
		ex("alice", "POST", "https://api.example.test/v1/users", 201, `{"name":"x"}`, `{}`),
	})
	if len(entries) != 0 {
		t.Fatalf("REST traffic must not flag: %+v", entries)
	}
}

func TestDetailForEveryVerdict(t *testing.T) {
	for _, verdict := range []string{VerdictWSDLServed, VerdictNoWSSecurity,
		VerdictActionMismatch, VerdictFaultDetail, VerdictOperationServed, "unknown"} {
		e := Entry{Verdict: verdict, Operation: "GetUser",
			FaultCategories: []string{"sql"}, Identities: []string{"alice"},
			Hits: 1, Statuses: []int{200}}
		if e.Detail() == "" {
			t.Errorf("empty detail for %s", verdict)
		}
	}
	// Unknown operation renders readably.
	e := Entry{Verdict: VerdictOperationServed, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "unknown operation") {
		t.Fatalf("detail=%s", e.Detail())
	}
}
