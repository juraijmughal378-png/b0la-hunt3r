package soapguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Scanner edge cases: malformed markup must degrade to
// "not detected", never panic or invent an operation.
func TestScannerEdgeCases(t *testing.T) {
	cases := []struct {
		body      string
		envelope  bool
		operation string
		security  bool
	}{
		{"", false, "", false},
		{"no markup at all", false, "", false},
		{"<soap:Envelope", false, "", false},            // unterminated tag
		{"<soap:Envelope><soap:Body>", true, "", false}, // body with no child
		{"<soap:Envelope><soap:Body/></soap:Envelope>", true, "", false},
		{"<soap:Envelope><soap:Body></soap:Body></soap:Envelope>", true, "", false},
		{"</soap:Envelope><soap:Envelope><soap:Body><Ping/></soap:Body>", true, "Ping", false},
		{"<soap:Envelope></soap:Envelope>", true, "", false}, // closes before Body
		{"<soap:Envelope><soap:Header/></soap:Envelope>", true, "", false},
		{"<soap:Envelope><soap:Header><wsse:Security/></soap:Header><soap:Body><Ping/></soap:Body>", true, "Ping", true},
		{"<soap:Envelope><soap:Header><x:Wrap><wsse:Security/></x:Wrap></soap:Header><soap:Body><Ping/></soap:Body>", true, "Ping", true},
		{"<soap:Envelope><soap:Header><wsse:Security></wsse:Security></soap:Header><soap:Body><Ping/></soap:Body>", true, "Ping", true},
		{"<soap:Envelope><soap:Header><Other/></soap:Header><soap:Body><Ping/></soap:Body>", true, "Ping", false},
		{"<soap:Envelope><soap:Header><Other></Other></soap:Header><soap:Body><Ping/></soap:Body>", true, "Ping", false},
		{`<soap:Envelope xmlns:soap="urn:x" note="a>b"><soap:Body><Ping/></soap:Body>`, true, "Ping", false},
		{`<soap:Envelope note='a>b'><soap:Body><Ping/></soap:Body>`, true, "Ping", false},
		{"<soap:Envelope><soap:Body><!-- c --><?pi x?><Ping/></soap:Body>", true, "Ping", false},
		{"<!-- unterminated", false, "", false},
		{"<![CDATA[ unterminated", false, "", false},
		{"<?pi unterminated", false, "", false},
		{"<!DOCTYPE doc [ <!ENTITY x 'y>z'>", false, "", false},
		{"<1bad>", false, "", false},
		{"<>", false, "", false},
		{"<soap:Envelope><soap:Body><ns:Ping/></soap:Body>", true, "Ping", false},
		{"<Envelope xmlns=\"http://www.w3.org/2003/05/soap-envelope\"><Body><Ping/></Body>", true, "Ping", false},
		{"<Envelope><Body><Ping/></Body></Envelope><soap:Envelope><soap:Body><Pong/></soap:Body>", true, "Pong", false},
	}
	for _, tc := range cases {
		got := scanEnvelope(tc.body)
		if got.envelope != tc.envelope || got.operation != tc.operation || got.hasSecurity != tc.security {
			t.Errorf("scanEnvelope(%q) = %+v, want envelope=%v operation=%q security=%v",
				tc.body, got, tc.envelope, tc.operation, tc.security)
		}
	}
}

func TestCleanOperation(t *testing.T) {
	for name, want := range map[string]string{
		"GetUser":                                "GetUser",
		"_private":                               "_private",
		"op-1.2":                                 "op-1.2",
		"":                                       "",
		"1st":                                    "",
		"-bad":                                   "",
		".bad":                                   "",
		"has space":                              "",
		"a/b":                                    "",
		strings.Repeat("a", maxOperationBytes+1): "",
		// Token-shaped element name: dropped, not recorded.
		"0123456789abcdef0123456789abcdef": "",
	} {
		if got := cleanOperation(name); got != want {
			t.Errorf("cleanOperation(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestWSDLShapedVariants(t *testing.T) {
	for body, want := range map[string]bool{
		"": false,
		`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"/>`: true,
		`<definitions><types/></definitions>`:                               true,
		`<definitions><message/></definitions>`:                             true,
		`<definitions><portType/></definitions>`:                            true,
		`<definitions><binding/></definitions>`:                             true,
		`<definitions><service/></definitions>`:                             true,
		`<definitions></definitions>`:                                       false,
		`<types/><message/>`:                                                false, // no definitions
		`<!-- <definitions><types/></definitions> -->`:                      false,
	} {
		if got := wsdlShaped(body); got != want {
			t.Errorf("wsdlShaped(%q) = %v, want %v", body, got, want)
		}
	}
}

func TestFaultCategoriesVariants(t *testing.T) {
	wrap := func(inner string) string {
		return `<soap:Envelope><soap:Body><soap:Fault>` + inner + `</soap:Fault></soap:Body></soap:Envelope>`
	}
	cases := []struct {
		body string
		want string // comma-joined categories, "" for none
	}{
		{"", ""},
		{`<html>SQLException</html>`, ""}, // no Fault element
		{wrap(`<faultstring>ok</faultstring>`), ""},
		{wrap(`<faultstring>Traceback (most recent call last)</faultstring>`), "exception"},
		{wrap(`<faultstring>ORA-00942: table or view does not exist</faultstring>`), "sql"},
		{wrap(`<faultstring>goroutine 12 [running]: stack trace</faultstring>`), "stack"},
		{wrap(`<faultstring>failed opening C:\inetpub\wwwroot\app.php</faultstring>`), "path"},
		{wrap(`<detail>SQLException</detail>`), ""}, // detail is not faultstring
		{`<soap:Fault/>`, ""},
		{`<soap:Fault><faultstring>panic: runtime error`, "exception"}, // unterminated
		{wrap(`<faultstring></faultstring><faultstring>SQLException</faultstring>`), "exception,sql"},
	}
	for _, tc := range cases {
		got := strings.Join(faultCategories(tc.body), ",")
		if got != tc.want {
			t.Errorf("faultCategories(%q) = %q, want %q", tc.body, got, tc.want)
		}
	}
}

func TestRecordedActionVariants(t *testing.T) {
	hdr := func(name, value string) models.HeaderRecord {
		return models.HeaderRecord{Name: name, Present: true, Value: value}
	}
	cases := []struct {
		headers []models.HeaderRecord
		want    string
		ok      bool
	}{
		{nil, "", false},
		{[]models.HeaderRecord{hdr("soapaction", "urn:Ping")}, "urn:Ping", true},
		{[]models.HeaderRecord{{Name: "soapaction", Present: true}}, "", false},
		{[]models.HeaderRecord{hdr("content-type", "text/xml")}, "", false},
		{[]models.HeaderRecord{hdr("content-type", `application/soap+xml; action="urn:Ping"`)}, `"urn:Ping"`, true},
		{[]models.HeaderRecord{hdr("content-type", "application/soap+xml; charset=utf-8")}, "", false},
		{[]models.HeaderRecord{hdr("content-type", "application/soap+xml; action")}, "", false},
	}
	for _, tc := range cases {
		got, ok := recordedAction(tc.headers)
		if got != tc.want || ok != tc.ok {
			t.Errorf("recordedAction(%+v) = %q,%v want %q,%v", tc.headers, got, ok, tc.want, tc.ok)
		}
	}
}

func TestActionNamesOtherOperation(t *testing.T) {
	for action, want := range map[string]bool{
		"":                   false,
		`""`:                 false,
		"*":                  false,
		"Ping":               false,
		"urn:Ping":           false,
		"http://x.test/Ping": false,
		"http://x.test/Pong": true,
		"Pong":               true,
		"  'urn:Pong'  ":     true,
		"http://x.test/":     false, // names nothing
	} {
		if got := actionNamesOtherOperation(action, "Ping"); got != want {
			t.Errorf("actionNamesOtherOperation(%q, Ping) = %v, want %v", action, got, want)
		}
	}
}

func TestSoapContentTypeVariants(t *testing.T) {
	hdr := func(value string) []models.HeaderRecord {
		return []models.HeaderRecord{{Name: "content-type", Present: true, Value: value}}
	}
	for value, want := range map[string]bool{
		"application/soap+xml":                true,
		"application/soap+xml; charset=utf-8": true,
		"text/xml":                            true,
		"TEXT/XML; charset=utf-8":             true,
		"application/json":                    false,
		"":                                    false,
	} {
		if got := soapContentType(hdr(value)); got != want {
			t.Errorf("soapContentType(%q) = %v, want %v", value, got, want)
		}
	}
	if soapContentType(nil) {
		t.Error("nil headers must be false")
	}
}

func TestHasWSDLQuery(t *testing.T) {
	for rawURL, want := range map[string]bool{
		"https://x.test/svc?wsdl":      true,
		"https://x.test/svc?WSDL=1":    true,
		"https://x.test/svc?a=1&wsdl=": true,
		"https://x.test/svc":           false,
		"https://x.test/svc?wsdlx=1":   false,
		"https://x.test/svc?x=wsdl":    false,
		"://bad url":                   false,
	} {
		if got := hasWSDLQuery(rawURL); got != want {
			t.Errorf("hasWSDLQuery(%q) = %v, want %v", rawURL, got, want)
		}
	}
}

func TestTemplateOf(t *testing.T) {
	for rawURL, want := range map[string]string{
		"https://x.test/services/UserService":                     "/services/UserService",
		"https://x.test/services/123/UserService":                 "/services/{id}/UserService",
		"https://x.test/a/11111111-1111-1111-1111-111111111111/b": "/a/{id}/b",
		"https://x.test/a/0123456789abcdef01234567/b":             "/a/{id}/b",
		"https://x.test/": "/",
		"":                "/",
		"://bad url":      "/",
	} {
		if got := templateOf(rawURL); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", rawURL, got, want)
		}
	}
}

func TestResponseOperation(t *testing.T) {
	for op, want := range map[string]string{
		"GetUserResponse": "GetUser",
		"Response":        "Response",
		"Fault":           "",
		"Ping":            "Ping",
		"":                "",
	} {
		if got := responseOperation(op); got != want {
			t.Errorf("responseOperation(%q) = %q, want %q", op, got, want)
		}
	}
}

func TestScanCap(t *testing.T) {
	// Envelope beyond the 1 MiB cap is not judged.
	body := strings.Repeat("x", maxScanBytes) + soapReq("DeleteUser", "")
	if scanEnvelope(body).envelope {
		t.Fatal("envelope past the scan cap must not be detected")
	}
	if len(capped(body)) != maxScanBytes {
		t.Fatal("capped must truncate to the cap")
	}
	if capped("short") != "short" {
		t.Fatal("capped must leave short bodies alone")
	}
}

func TestFaultAggregationUnionsCategories(t *testing.T) {
	fault := func(text string) string {
		return `<soap:Envelope><soap:Body><soap:Fault><faultstring>` + text + `</faultstring></soap:Fault></soap:Body></soap:Envelope>`
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 500, soapReq("Ping", ""), fault("SQLException")),
		ex("bob", "POST", svc, 500, soapReq("Ping", ""), fault("failed in /home/app/run.php")),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	if strings.Join(entries[0].FaultCategories, ",") != "exception,path,sql" {
		t.Fatalf("categories=%v", entries[0].FaultCategories)
	}
}

func TestScannerTruncatedAndStrayClosing(t *testing.T) {
	if got := scanEnvelope("<soap:Envelope>"); !got.envelope || got.operation != "" {
		t.Fatalf("truncated envelope: %+v", got)
	}
	got := scanEnvelope("<soap:Envelope></stray><soap:Body><Ping/></soap:Body>")
	if got.operation != "Ping" {
		t.Fatalf("stray closing tag: %+v", got)
	}
}

func TestDuplicateAggregationAndOperationSort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", svc, 200, soapReq("Ping", ""), ""),
		ex("alice", "POST", svc, 200, soapReq("Ping", ""), ""),
		ex("alice", "POST", svc, 200, soapReq("Alpha", ""), ""),
	})
	if len(entries) != 2 || entries[0].Operation != "Alpha" ||
		entries[1].Operation != "Ping" || entries[1].Hits != 2 ||
		len(entries[1].Identities) != 1 || len(entries[1].Statuses) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
}
