package xxe

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const xmlExternalSystem = `<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   body,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestExternalEntitySystemServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 200, xmlExternalSystem),
	}))
	if e.Verdict != VerdictExternalEntityServed || e.Marker != MarkerXMLExternalEntity {
		t.Fatalf("entry = %+v", e)
	}
	if e.Method != "POST" || e.Endpoint != "https://api.example.test/import" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if !strings.Contains(e.Detail(), "signal only") {
		t.Fatalf("detail must stay a signal, not a finding: %s", e.Detail())
	}
}

func TestExternalEntityVariants(t *testing.T) {
	for name, body := range map[string]string{
		"public":            `<!DOCTYPE root [<!ENTITY x PUBLIC "-//EXAMPLE//DTD X//EN" "https://example.test/x.dtd">]><root>&x;</root>`,
		"parameter entity":  `<!DOCTYPE root [<!ENTITY % pe SYSTEM "https://example.test/x.dtd"> %pe;]><root/>`,
		"json escaped":      `{"xml":"<!DOCTYPE root [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><root/>"}`,
		"lowercase keyword": `<!doctype root [<!entity x system "file:///etc/passwd">]><root>&x;</root>`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/import", 201, body),
		}))
		if e.Marker != MarkerXMLExternalEntity || e.Verdict != VerdictExternalEntityServed {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
	// An external DTD subset is the same surface with no
	// ENTITY declaration at all.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 200,
			`<!DOCTYPE root SYSTEM "https://example.test/x.dtd"><root/>`),
	}))
	if e.Marker != MarkerXMLExternalDTD || e.Verdict != VerdictExternalEntityServed {
		t.Fatalf("external DTD entry = %+v", e)
	}
}

func TestMarkerRefusedOnly4xx(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 400, xmlExternalSystem),
		ex("bob", "POST", "https://api.example.test/import", 422, xmlExternalSystem),
		ex("alice", "POST", "https://api.example.test/import", 403, xmlExternalSystem),
	}))
	if e.Verdict != VerdictMarkerRefused || e.Hits != 3 {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Statuses, []int{400, 403, 422}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "post", "https://API.example.test/import/42?token=aaa", 200, xmlExternalSystem),
		ex("alice", "POST", "https://api.example.test/import/7?token=bbb", 200, xmlExternalSystem),
		ex("alice", "POST", "https://alice:hunter2@api.example.test/import/550e8400-e29b-41d4-a716-446655440000/", 403, xmlExternalSystem),
		ex("bob", "POST", "https://api.example.test/import/42?token=aaa", 200, xmlExternalSystem),
	}))
	if e.Endpoint != "https://api.example.test/import/{id}" || e.Method != "POST" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Hits != 4 ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Endpoint, "hunter2") || strings.Contains(e.Detail(), "hunter2") ||
		strings.Contains(e.Endpoint, "token") {
		t.Fatalf("endpoint/detail leaks query or userinfo: %+v / %s", e, e.Detail())
	}
}

func TestPercentEncodedMarkerDetected(t *testing.T) {
	body := `xml=%3C%21DOCTYPE+root+%5B%3C%21ENTITY+x+SYSTEM+%22file%3A%2F%2F%2Fetc%2Fpasswd%22%3E%5D%3E%3Croot%2F%3E`
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 200, body),
	}))
	if e.Marker != MarkerXMLExternalEntity || e.Verdict != VerdictExternalEntityServed {
		t.Fatalf("entry = %+v", e)
	}
}

func TestMarkerInconclusiveAndServedOutranks(t *testing.T) {
	for _, status := range []int{0, 101, 302, 500, 503} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/import", status, xmlExternalSystem),
		}))
		if e.Verdict != VerdictMarkerInconclusive {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
	// A refusal mixed with another failure is not "only refused".
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 403, xmlExternalSystem),
		ex("alice", "POST", "https://api.example.test/import", 500, xmlExternalSystem),
	}))
	if e.Verdict != VerdictMarkerInconclusive {
		t.Fatalf("mixed verdict = %s", e.Verdict)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 403, xmlExternalSystem),
		ex("bob", "POST", "https://api.example.test/import", 201, xmlExternalSystem),
	}))
	if e.Verdict != VerdictExternalEntityServed || e.Hits != 2 ||
		!reflect.DeepEqual(e.Statuses, []int{201, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestBenignBodiesIgnored(t *testing.T) {
	bodies := []string{
		`<?xml version="1.0"?><root><name>alice</name></root>`,
		`<!DOCTYPE html><html><body>hello</body></html>`,
		`<!DOCTYPE root [<!ENTITY greeting "hello">]><root>&greeting; &amp;</root>`,
		`<!DOCTYPE root [<!ELEMENT root (#PCDATA)>]><root>SYSTEM PUBLIC ENTITY</root>`,
		`<root>&custom;</root>`,
		`{"name":"alice","note":"hello world","count":42}`,
		// Deserialization markers are deserial's axis, not this one.
		`{"data":"rO0ABXNyABFqYXZhLmxhbmcuU3RyaW5n"}`,
		`O:8:"stdClass":0:{}`,
	}
	exchanges := []models.Exchange{}
	for _, body := range bodies {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://api.example.test/import", 200, body))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("benign bodies produced entries: %+v", entries)
	}
}

func TestResponseBodyMarkerIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice",
		Method:        "POST",
		URL:           "https://api.example.test/import",
		Status:        200,
		RequestBody:   `{"name":"alice"}`,
		ResponseBody:  xmlExternalSystem,
	}})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRelativeAndMalformedURLTemplate(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "/import/42?token=secret", 200, xmlExternalSystem),
	}))
	if e.Endpoint != "/import/{id}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "://not a url", 200, xmlExternalSystem),
	}))
	if e.Endpoint != "/" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
}

func TestSortOrderAndDetailValueFree(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://d.example.test/import", 403, xmlExternalSystem),
		ex("alice", "POST", "https://c.example.test/import", 500, xmlExternalSystem),
		ex("alice", "POST", "https://a.example.test/import", 200,
			`<!DOCTYPE root [<!ENTITY x SYSTEM "file:///`+secret+`">]><root>&x;</root>`),
	})
	want := []string{VerdictExternalEntityServed, VerdictMarkerInconclusive, VerdictMarkerRefused}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d] = %s, want %s", i, entries[i].Verdict, verdict)
		}
		if strings.Contains(entries[i].Detail(), secret) ||
			!strings.Contains(entries[i].Detail(), entries[i].Marker) {
			t.Fatalf("detail leaks or omits marker: %s", entries[i].Detail())
		}
	}
}

func TestEmptyInputAndInputsNotMutated(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	exchanges := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 200, xmlExternalSystem),
	}
	before := append([]models.Exchange{}, exchanges...)
	_ = Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("inputs mutated: %+v vs %+v", exchanges, before)
	}
}
