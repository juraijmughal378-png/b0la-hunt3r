package soapguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: disguised spellings must judge and
// aggregate with the plain form; secret-shaped labels
// never print; hand-built Detail claims only what its
// own fields support.

func reviewEnvelope(op string, security bool) string {
	header := ""
	if security {
		header = `<soap:Header><wsse:Security/></soap:Header>`
	}
	return `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		header + `<soap:Body><` + op + `/></soap:Body></soap:Envelope>`
}

func reviewSOAP(label, body string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: "POST",
		URL: "https://api.example.test/soap", Status: status, RequestBody: body}
}

func reviewVerdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestReviewDisguisedSpellings(t *testing.T) {
	// Math operation name must not evade the sensitive
	// no-WS-Security judgement.
	entries := Analyze([]models.Exchange{
		reviewSOAP("alice", reviewEnvelope("𝐃eleteUser", false), 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictNoWSSecurity]; !ok {
		t.Fatalf("math sensitive operation evaded: %+v", entries)
	}
	// Math Security element must not fabricate the loud
	// no-WS-Security verdict when security is present.
	body := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:Header><wsse:𝐒ecurity/></soap:Header>` +
		`<soap:Body><DeleteUser/></soap:Body></soap:Envelope>`
	entries = Analyze([]models.Exchange{reviewSOAP("alice", body, 200)})
	if _, ok := reviewVerdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Fatalf("math Security fabricated no-wssecurity: %+v", entries)
	}
	// Math Envelope/Body local names still inventory.
	body = `<soap:𝐄nvelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:𝐁ody><GetUser/></soap:𝐁ody></soap:𝐄nvelope>`
	entries = Analyze([]models.Exchange{reviewSOAP("alice", body, 200)})
	if _, ok := reviewVerdicts(entries)[VerdictOperationServed]; !ok {
		t.Fatalf("math Envelope evaded: %+v", entries)
	}
	// Math faultstring detail still categorises.
	e := reviewSOAP("alice", reviewEnvelope("GetUser", true), 500)
	e.ResponseBody = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">` +
		`<soap:Body><soap:Fault><faultstring>𝐄xception in module</faultstring>` +
		`</soap:Fault></soap:Body></soap:Envelope>`
	fault := reviewVerdicts(Analyze([]models.Exchange{e}))[VerdictFaultDetail]
	if len(fault.FaultCategories) == 0 {
		t.Fatal("math fault detail evaded")
	}
	// Math definitions element still reads as WSDL.
	e = reviewSOAP("alice", "", 200)
	e.ResponseBody = `<wsdl:𝐝efinitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"></wsdl:𝐝efinitions>`
	if _, ok := reviewVerdicts(Analyze([]models.Exchange{e}))[VerdictWSDLServed]; !ok {
		t.Fatal("math WSDL definitions evaded")
	}
	// Disguised content-type / SOAPAction header names
	// and wsdl query key must not evade detection.
	e = reviewSOAP("alice", "", 200)
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "ｃontent-type", Value: "text/xml", Present: true},
		{Name: "𝐒OAPAction", Value: `"GetUser"`, Present: true},
	}
	if _, ok := reviewVerdicts(Analyze([]models.Exchange{e}))[VerdictOperationServed]; !ok {
		t.Fatal("disguised SOAP headers evaded")
	}
	// Math identity twin aggregates as one identity.
	entries = Analyze([]models.Exchange{
		reviewSOAP("alice", reviewEnvelope("GetUser", true), 200),
		reviewSOAP("𝐚lice", reviewEnvelope("GetUser", true), 200),
	})
	op := reviewVerdicts(entries)[VerdictOperationServed]
	if len(op.Identities) != 1 {
		t.Fatalf("math twin split identity: %+v", op)
	}
	// Positive control: genuine sensitive op without
	// security still loud; with security still quiet.
	entries = Analyze([]models.Exchange{
		reviewSOAP("alice", reviewEnvelope("DeleteUser", false), 200),
	})
	if e := reviewVerdicts(entries)[VerdictNoWSSecurity]; !e.Loud {
		t.Fatalf("genuine no-wssecurity lost: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		reviewSOAP("alice", reviewEnvelope("DeleteUser", true), 200),
	})
	if _, ok := reviewVerdicts(entries)[VerdictNoWSSecurity]; ok {
		t.Fatalf("secured operation flagged: %+v", entries)
	}
}

func TestReviewSecretLabelsAndSegments(t *testing.T) {
	for _, label := range []string{
		"whsec_abc123secret", "npm_abc123secret",
		"password=hunter2secret", "alice,bob", "alice@localhost",
	} {
		for _, entry := range Analyze([]models.Exchange{
			reviewSOAP(label, reviewEnvelope("GetUser", true), 200),
		}) {
			joined := strings.Join(entry.Identities, ",") + entry.Detail()
			for _, leak := range []string{"whsec_", "npm_", "hunter2secret", "alice,bob", "alice@localhost"} {
				if strings.Contains(joined, leak) {
					t.Fatalf("label %q leaked %q: %s", label, leak, joined)
				}
			}
		}
	}
	e := reviewSOAP("alice", reviewEnvelope("GetUser", true), 200)
	e.URL = "https://api.example.test/usr_41/soap"
	for _, entry := range Analyze([]models.Exchange{e}) {
		if strings.Contains(entry.Template, "usr_41") {
			t.Fatalf("ID segment printed: %+v", entry)
		}
	}
	e.URL = "https://api.example.test/alice@localhost/soap"
	for _, entry := range Analyze([]models.Exchange{e}) {
		if strings.Contains(entry.Template, "alice@localhost") {
			t.Fatalf("email segment printed: %+v", entry)
		}
	}
}

func TestReviewHandBuiltDetail(t *testing.T) {
	d := Entry{Template: "/soap", Method: "POST", Verdict: VerdictNoWSSecurity,
		Loud: true, Operation: "whsec_abc123secret",
		Identities: []string{"alice", "alice"}, Hits: -1,
		Statuses: []int{500, 500}}.Detail()
	if strings.Contains(d, "served 2xx") || strings.Contains(d, "whsec_") ||
		strings.Contains(d, "-1") || strings.Contains(d, "alice, alice") ||
		strings.Contains(d, "500,500") {
		t.Fatalf("refuted hand-built Detail: %s", d)
	}
	d = Entry{Template: "/soap", Method: "POST", Verdict: VerdictNoWSSecurity,
		Loud: true, Operation: "DeleteUser",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}.Detail()
	if !strings.Contains(d, "served 2xx") || !strings.Contains(d, "DeleteUser") {
		t.Fatalf("consistent Detail lost: %s", d)
	}
}
