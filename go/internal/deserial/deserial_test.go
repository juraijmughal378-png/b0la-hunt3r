package deserial

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const (
	javaBase64 = `{"data":"rO0ABXNyABFqYXZhLmxhbmcuU3RyaW5n"}`
	phpObject  = `O:8:"stdClass":0:{}`
	yamlObject = "value: !!python/object/apply:os.system ['id']\n"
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

func TestMarkerRefusedAndServedOutranks(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/load", 400, phpObject),
		ex("bob", "POST", "https://api.example.test/load", 422, phpObject),
	}))
	if e.Verdict != VerdictMarkerRefused || e.Hits != 2 ||
		!reflect.DeepEqual(e.Statuses, []int{400, 422}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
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

func TestPercentEncodedMarkerDetected(t *testing.T) {
	body := `data=O%3A8%3A%22stdClass%22%3A0%3A%7B%7D`
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/load", 200, body),
	}))
	if e.Marker != MarkerPHPSerializedObject || e.Verdict != VerdictDeserializationMarkerServed {
		t.Fatalf("entry = %+v", e)
	}
}

func TestBenignBodiesIgnored(t *testing.T) {
	bodies := []string{
		`{"name":"alice","note":"hello world","count":42}`,
		"name: alice\ncount: !!int 42\nlabel: !!str hello\n",
		`{"data":"aGVsbG8td29ybGQ="}`,
		`{"id":"deadbeefaced1234"}`,
		`{"id":"xaced0005deadbeef"}`,
		`{"note":"rO0A is a prefix"}`,
		`a:1:{i:0;s:3:"foo";}`,
		`{"note":"O:8:stdClass without quotes"}`,
		`{"note":"BinaryFormatter is deprecated"}`,
		`{"data":"gASVAAAAAAAA"}`,
		// XML external entities are xxe's axis, not this one.
		`<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root>&x;</root>`,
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

func TestResponseBodyMarkerIgnoredAndEmptyInput(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice",
		Method:        "POST",
		URL:           "https://api.example.test/load",
		Status:        200,
		RequestBody:   `{"name":"alice"}`,
		ResponseBody:  javaBase64,
	}})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSortOrderAndDetailValueFree(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://d.example.test/load", 403, yamlObject),
		ex("alice", "POST", "https://c.example.test/load", 500,
			`O:8:"stdClass":1:{s:6:"secret";s:21:"`+secret+`";}`),
		ex("alice", "POST", "https://b.example.test/load", 200,
			`{"data":"rO0ABXNyABFqYXZh","note":"`+secret+`"}`),
	})
	want := []string{VerdictDeserializationMarkerServed, VerdictMarkerInconclusive, VerdictMarkerRefused}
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

func TestInputsNotMutated(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/load", 200, javaBase64),
		ex("bob", "POST", "https://api.example.test/load", 403, phpObject),
	}
	before := append([]models.Exchange{}, exchanges...)
	_ = Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("inputs mutated: %+v vs %+v", exchanges, before)
	}
}
