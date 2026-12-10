package xxe

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	xmlExternalSystem = `<?xml version="1.0"?><!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`
	javaBase64        = `{"data":"rO0ABXNyABFqYXZhLmxhbmcuU3RyaW5n"}`
	phpObject         = `O:8:"stdClass":0:{}`
	yamlObject        = "value: !!python/object/apply:os.system ['id']\n"
)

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

func TestJavaSerializedMarkers(t *testing.T) {
	for name, body := range map[string]string{
		"base64":    javaBase64,
		"hex":       `{"data":"aced0005737200116a6176612e6c616e672e537472696e67"}`,
		"hex upper": `data=ACED0005737200116A617661`,
		"raw":       "\xac\xed\x00\x05sr\x00\x11java.lang.String",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		}))
		if e.Marker != MarkerJavaSerialized || e.Verdict != VerdictDeserializationMarkerServed {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
}

func TestPHPSerializedObjectMarkers(t *testing.T) {
	for name, body := range map[string]string{
		"raw":          phpObject,
		"nested":       `a:1:{i:0;O:8:"stdClass":0:{}}`,
		"json escaped": `{"data":"O:8:\"stdClass\":0:{}"}`,
		"form field":   `data=O:12:"ExampleClass":1:{s:2:"id";i:7;}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		}))
		if e.Marker != MarkerPHPSerializedObject || e.Verdict != VerdictDeserializationMarkerServed {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
}

func TestDotNetBinaryFormatterMarkers(t *testing.T) {
	for name, body := range map[string]string{
		"base64":     `{"data":"AAEAAAD/////AQAAAAAAAAAMAgAAAA=="}`,
		"base64 url": `{"data":"AAEAAAD_____AQAAAAAAAAAMAgAAAA=="}`,
		"hex":        `{"data":"0001000000ffffffff0100000000000000"}`,
		"raw":        "\x00\x01\x00\x00\x00\xff\xff\xff\xff\x01\x00\x00\x00",
		"type name":  `{"__type":"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter"}`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		}))
		if e.Marker != MarkerDotNetBinaryFormatter || e.Verdict != VerdictDeserializationMarkerServed {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
}

func TestYAMLUnsafeTagMarkers(t *testing.T) {
	for name, body := range map[string]string{
		"object":       "value: !!python/object {state: [1, 2]}\n",
		"object apply": yamlObject,
		"object new":   "value: !!python/object/new:os.system ['id']\n",
		"expanded tag": "value: !<tag:yaml.org,2002:python/object/apply:os.system> ['id']\n",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		}))
		if e.Marker != MarkerYAMLUnsafeTag || e.Verdict != VerdictDeserializationMarkerServed {
			t.Fatalf("%s: entry = %+v", name, e)
		}
	}
}

func TestPickleMarkers(t *testing.T) {
	for name, body := range map[string]string{
		// Contiguous base64 tokens decoding to whole
		// pickle streams (protocol 4, 2 and 0).
		"base64 protocol 4": `{"data":"gASVCgAAAAAAAAB9lIwBYZRLAXMu"}`,
		"base64 protocol 2": `{"data":"gAJdcQAoSwFLAmUu"}`,
		"base64 protocol 0": `{"data":"KGRwMApWYQpwMQpJMQpzLg=="}`,
		"raw protocol 4":    "\x80\x04\x95\x0a\x00\x00\x00\x00\x00\x00\x00}\x94\x8c\x01a\x94K\x01s.",
		"raw protocol 0":    "(dp0\nVa\np1\nI1\ns.",
		"json protocol 0":   `{"data":"(dp0\nVa\np1\nI1\ns."}`,
		"global opcode":     "cos\nsystem\np0\n.",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		}))
		if e.Marker != MarkerPythonPickle || e.Verdict != VerdictDeserializationMarkerServed {
			t.Fatalf("%s: entry = %+v", name, e)
		}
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

func TestMarkerInconclusiveStatuses(t *testing.T) {
	for _, status := range []int{0, 101, 302, 500, 503} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", status, javaBase64),
		}))
		if e.Verdict != VerdictMarkerInconclusive {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
	// A refusal mixed with another failure is not "only refused".
	for _, statuses := range [][2]int{{403, 500}, {403, 302}, {400, 0}} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", statuses[0], javaBase64),
			ex("alice", "POST", "https://api.example.test/load", statuses[1], javaBase64),
		}))
		if e.Verdict != VerdictMarkerInconclusive {
			t.Fatalf("statuses %v verdict = %s", statuses, e.Verdict)
		}
	}
}

func TestServedOutranksRefusalAndFailure(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 403, xmlExternalSystem),
		ex("bob", "POST", "https://api.example.test/import", 201, xmlExternalSystem),
	}))
	if e.Verdict != VerdictExternalEntityServed || e.Hits != 2 ||
		!reflect.DeepEqual(e.Statuses, []int{201, 403}) {
		t.Fatalf("entry = %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/load", 500, phpObject),
		ex("alice", "POST", "https://api.example.test/load", 204, phpObject),
	}))
	if e.Verdict != VerdictDeserializationMarkerServed {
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

func TestGroupingSeparatesMethodEndpointAndMarker(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// One body, two markers: one entry each, one hit each.
		ex("alice", "POST", "https://api.example.test/load", 200, javaBase64+" "+phpObject),
		ex("alice", "GET", "https://api.example.test/load", 200, javaBase64),
		ex("alice", "POST", "https://api.example.test/other", 200, javaBase64),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Method+" "+e.Endpoint+" "+e.Marker] = true
		if e.Hits != 1 {
			t.Fatalf("entry hits = %+v", e)
		}
	}
	for _, want := range []string{
		"POST https://api.example.test/load " + MarkerJavaSerialized,
		"POST https://api.example.test/load " + MarkerPHPSerializedObject,
		"GET https://api.example.test/load " + MarkerJavaSerialized,
		"POST https://api.example.test/other " + MarkerJavaSerialized,
	} {
		if !seen[want] {
			t.Fatalf("missing %q in %v", want, seen)
		}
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

func TestBenignBodiesIgnored(t *testing.T) {
	bodies := []string{
		// Benign XML, including a DOCTYPE with no external
		// reference, an internal entity, and bare references.
		`<?xml version="1.0"?><root><name>alice</name></root>`,
		`<!DOCTYPE html><html><body>hello</body></html>`,
		`<!DOCTYPE root [<!ENTITY greeting "hello">]><root>&greeting; &amp;</root>`,
		`<!DOCTYPE root [<!ELEMENT root (#PCDATA)>]><root>SYSTEM PUBLIC ENTITY</root>`,
		`<root>&custom;</root>`,
		// Benign JSON and YAML.
		`{"name":"alice","note":"hello world","count":42}`,
		"name: alice\ncount: !!int 42\nlabel: !!str hello\n",
		// Near-misses for each deserialization marker.
		`{"data":"aGVsbG8td29ybGQ="}`,              // base64 "hello-world"
		`{"id":"deadbeefaced1234"}`,                // aced inside a hex id
		`{"id":"xaced0005deadbeef"}`,               // magic not at a token boundary
		`{"note":"rO0A is a prefix"}`,              // truncated Java base64
		`a:1:{i:0;s:3:"foo";}`,                     // PHP array, no object
		`{"note":"O:8:stdClass without quotes"}`,   // no quoted class name
		`{"note":"BinaryFormatter is deprecated"}`, // mention, not the type name
		`{"data":"gASVAAAAAAAA"}`,                  // pickle header bytes, no STOP
	}
	exchanges := []models.Exchange{}
	for _, body := range bodies {
		exchanges = append(exchanges,
			ex("alice", "POST", "https://api.example.test/load", 200, body))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("benign bodies produced entries: %+v", entries)
	}
}

func TestResponseBodyMarkerIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice",
		Method:        "POST",
		URL:           "https://api.example.test/load",
		Status:        200,
		RequestBody:   `{"name":"alice"}`,
		ResponseBody:  xmlExternalSystem + javaBase64,
	}})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRelativeAndMalformedURLTemplate(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "/import/42?token=aaa", 200, xmlExternalSystem),
	}))
	if e.Endpoint != "/import/{id}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "://not a url", 200, javaBase64),
	}))
	if e.Endpoint != "/" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://d.example.test/load", 403, yamlObject),          // refused
		ex("alice", "POST", "https://c.example.test/load", 500, phpObject),           // inconclusive
		ex("alice", "POST", "https://b.example.test/load", 200, javaBase64),          // deserialization served
		ex("alice", "POST", "https://a.example.test/import", 200, xmlExternalSystem), // external entity served
	})
	want := []struct{ verdict, endpoint string }{
		{VerdictExternalEntityServed, "https://a.example.test/import"},
		{VerdictDeserializationMarkerServed, "https://b.example.test/load"},
		{VerdictMarkerInconclusive, "https://c.example.test/load"},
		{VerdictMarkerRefused, "https://d.example.test/load"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Endpoint, w.verdict, w.endpoint)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/load", 200, ""),
		ex("alice", "GET", "https://api.example.test/load", 200, ""),
	}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailValueFreeForEveryVerdict(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://a.example.test/import", 200,
			`<!DOCTYPE root [<!ENTITY x SYSTEM "file:///`+secret+`">]><root>&x;</root>`),
		ex("alice", "POST", "https://b.example.test/load", 200,
			`{"data":"rO0ABXNyABFqYXZh","note":"`+secret+`"}`),
		ex("alice", "POST", "https://c.example.test/load", 500,
			`O:8:"stdClass":1:{s:6:"secret";s:21:"`+secret+`";}`),
		ex("alice", "POST", "https://d.example.test/load", 403,
			"value: !!python/object/apply:os.system ['"+secret+"']\n"),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		detail := e.Detail()
		if detail == "" {
			t.Fatalf("empty detail for %+v", e)
		}
		if strings.Contains(detail, secret) || strings.Contains(e.Endpoint, secret) ||
			strings.Contains(e.Marker, secret) {
			t.Fatalf("body leaked in %+v / %s", e, detail)
		}
		if !strings.Contains(detail, e.Marker) {
			t.Fatalf("detail should name the marker kind only: %s", detail)
		}
	}
	for _, verdict := range []string{
		VerdictExternalEntityServed, VerdictDeserializationMarkerServed,
		VerdictMarkerInconclusive, VerdictMarkerRefused,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}

func TestInputsNotMutated(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/import", 200, xmlExternalSystem),
		ex("bob", "POST", "https://api.example.test/load", 403, javaBase64),
	}
	before := append([]models.Exchange{}, exchanges...)
	_ = Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("inputs mutated: %+v vs %+v", exchanges, before)
	}
}
