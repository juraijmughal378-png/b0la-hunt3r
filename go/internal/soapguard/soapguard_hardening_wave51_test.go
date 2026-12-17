package soapguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const wave51Envelope = `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><DeleteUser/></soap:Body></soap:Envelope>`

func wave51Ex(identity, method, url string, status int, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status,
		RequestBody: req, ResponseBody: resp}
}

func TestWave51IdentityMethodPadding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/svc", 200, wave51Envelope, ""),
		wave51Ex(" alice ", " post ", "https://api.example.test/svc", 200, wave51Envelope, ""),
		wave51Ex("alice\nFAKE", "P OST", "https://api.example.test/svc", 200, wave51Envelope, ""),
		wave51Ex("alice\u200b", "POST\u00a0", "https://api.example.test/svc", 200, wave51Envelope, ""),
	})
	for _, e := range entries {
		if e.Hits != 4 {
			t.Fatalf("entry not aggregated: %+v (all %+v)", e, entries)
		}
		if len(e.Identities) != 1 || e.Identities[0] != "alice" {
			t.Fatalf("identities = %v", e.Identities)
		}
		if strings.Contains(e.Detail(), "\n") {
			t.Fatalf("Detail carries injected line: %q", e.Detail())
		}
	}
	if len(entries) == 0 {
		t.Fatal("no entries")
	}
}

// Matrix parameter values and decoded control characters never
// reach the template; a semicolon-separated ?wsdl still counts
// as detection (but alone invents no operation).
func TestWave51TemplateAndWsdlQuery(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/svc;jsessionid=SHORTSECRET", 200, wave51Envelope, ""),
		wave51Ex("alice", "POST", "https://api.example.test/svc%0AFAKE", 200, wave51Envelope, ""),
	})
	for _, e := range entries {
		if strings.Contains(e.Template, "SHORTSECRET") || strings.Contains(e.Template, ";") ||
			strings.Contains(e.Template, "\n") {
			t.Fatalf("template leaks: %q", e.Template)
		}
	}
	wsdl := `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"><wsdl:service/></wsdl:definitions>`
	entries = Analyze([]models.Exchange{
		wave51Ex("alice", "GET", "https://api.example.test/svc?x=1;wsdl", 200, "", wsdl),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictWSDLServed {
			found = true
		}
	}
	if !found {
		t.Fatalf("served WSDL missed: %+v", entries)
	}
}

// WSDL/fault shapes quoted inside a JSON response are not a
// served WSDL or a SOAP fault.
func TestWave51JSONQuotedShapesQuiet(t *testing.T) {
	e := wave51Ex("alice", "GET", "https://api.example.test/svc?wsdl", 200, "",
		`{"doc":"<definitions><service/></definitions>","fault":"<Fault><faultstring>Exception at /home/x</faultstring></Fault>"}`)
	e.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json; charset=utf-8"},
	}
	if entries := Analyze([]models.Exchange{e}); len(entries) != 0 {
		t.Fatalf("JSON-quoted shapes counted: %+v", entries)
	}
}

// Fault detail inside a nested element still categorises; an
// action carrying matrix parameters names the same operation.
func TestWave51FaultNestedAndActionMatrix(t *testing.T) {
	fault := `<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><soap:Fault><faultstring><b>NullPointerException</b> at /home/app/x</faultstring></soap:Fault></soap:Body></soap:Envelope>`
	entries := Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/svc", 500, wave51Envelope, fault),
	})
	found := false
	for _, e := range entries {
		if e.Verdict == VerdictFaultDetail {
			found = true
			if strings.Contains(e.Detail(), "/home/app") {
				t.Fatalf("fault text leaked: %q", e.Detail())
			}
		}
	}
	if !found {
		t.Fatalf("nested fault detail missed: %+v", entries)
	}
	e := wave51Ex("alice", "POST", "https://api.example.test/svc", 200, wave51Envelope, "")
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/soap+xml; action=\"https://api.example.test/DeleteUser;jsessionid=SHORTSECRET\""},
	}
	for _, entry := range Analyze([]models.Exchange{e}) {
		if entry.Verdict == VerdictActionMismatch {
			t.Fatalf("matrix action read as mismatch: %+v", entry)
		}
		if strings.Contains(entry.Detail(), "SHORTSECRET") {
			t.Fatalf("action value leaked: %q", entry.Detail())
		}
	}
}

func TestWave51DeterminismBoundaries(t *testing.T) {
	input := []models.Exchange{
		wave51Ex("bob", "POST", "https://api.example.test/svc", 200, wave51Envelope, ""),
		wave51Ex("alice", "POST", "https://api.example.test/svc", 200, wave51Envelope, ""),
		wave51Ex("alice", "PUT", "https://api.example.test/svc", 500, wave51Envelope, ""),
	}
	got := Analyze(input)
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if want := Analyze(reversed); !reflect.DeepEqual(got, want) {
		t.Fatalf("order-dependent: %+v vs %+v", got, want)
	}
	// Refused sensitive operation is not loud-served.
	for _, e := range Analyze([]models.Exchange{
		wave51Ex("alice", "POST", "https://api.example.test/svc", 403, wave51Envelope, ""),
	}) {
		if e.Loud {
			t.Fatalf("refused operation loud: %+v", e)
		}
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("empty input: %+v", entries)
	}
}
