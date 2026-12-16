package deserial

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 11 (2026-12-16): adversarial FP/TP/boundary cases.

func hardeningMarkers(t *testing.T, body string) []Entry {
	t.Helper()
	return Analyze([]models.Exchange{ex("alice", "POST", "https://api.example.test/load", 200, body)})
}

// Base64 marker prefixes glued inside a longer token, or mentioned
// bare in prose, are not a serialized stream; a real token at a
// boundary still inventories.
func TestHardeningBase64MarkerBoundaries(t *testing.T) {
	for _, body := range []string{
		`{"note":"the rO0AB prefix means java"}`,
		`{"data":"xxrO0ABXNyABFqYXZhLmxhbmcuU3RyaW5n"}`,
		`{"note":"AAEAAAD///// is the dotnet header"}`,
		`{"data":"zzAAEAAAD/////AQAAAAAAAA"}`,
		`{"note":"xSystem.Runtime.Serialization.Formatters.Binary.BinaryFormatterFactory"}`,
	} {
		if entries := hardeningMarkers(t, body); len(entries) != 0 {
			t.Fatalf("body %q produced %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`{"data":"rO0ABXNyABFqYXZh"}`,
		"data=AAEAAAD/////AQAAAAAAAAAM",
		`{"type":"System.Runtime.Serialization.Formatters.Binary.BinaryFormatter"}`,
	} {
		if entries := hardeningMarkers(t, body); len(entries) != 1 {
			t.Fatalf("body %q produced %+v, want one", body, entries)
		}
	}
}

// A PHP object marker must be a well-formed serialized object:
// the declared class-name length must match, the class name must
// be a class name, and the property-count tail must follow.
func TestHardeningPHPObjectWellFormed(t *testing.T) {
	for _, body := range []string{
		`note O:2:"stdClass" mentioned`, // length lies
		`note O:8:"stdClass" mentioned`, // no :count:{ tail
		`O:8:"std Class":0:{}`,          // not a class name
		`O:0:"":0:{}`,                   // empty class
		`{"note":"O:99:\"x\":0:{}"}`,    // length lies, escaped
	} {
		if entries := hardeningMarkers(t, body); len(entries) != 0 {
			t.Fatalf("body %q produced %+v, want none", body, entries)
		}
	}
	for _, body := range []string{
		`O:8:"stdClass":0:{}`,
		`data=O:16:"App\ExampleClass":1:{s:2:"id";i:7;}`,
		`{"data":"O:8:\"stdClass\":0:{}"}`,
	} {
		entries := hardeningMarkers(t, body)
		if len(entries) != 1 || entries[0].Marker != MarkerPHPSerializedObject {
			t.Fatalf("body %q produced %+v, want php marker", body, entries)
		}
	}
}

// !!python/name and !!python/module are unsafe-construction tags
// too, in both spellings; a form-glued base64 pickle and a CRLF
// protocol-0 pickle inventory.
func TestHardeningYAMLNameModuleAndPickleForms(t *testing.T) {
	for _, body := range []string{
		"value: !!python/name:os.system\n",
		"value: !!python/module:os\n",
		"value: !<tag:yaml.org,2002:python/name:os.system>\n",
	} {
		entries := hardeningMarkers(t, body)
		if len(entries) != 1 || entries[0].Marker != MarkerYAMLUnsafeTag {
			t.Fatalf("body %q produced %+v, want yaml marker", body, entries)
		}
	}
	pickle := base64.StdEncoding.EncodeToString([]byte("\x80\x04\x95\x0e\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x94."))
	for _, body := range []string{
		"data=" + pickle,                  // form field, glued by '='
		"payload=" + pickle + "&x=1",      // form field with siblings
		"cposix\r\nsystem\r\np0\r\n.",     // CRLF protocol 0
		`{"data":"cposix\r\nsystem\r\n"}`, // JSON-escaped CRLF
	} {
		entries := hardeningMarkers(t, body)
		if len(entries) != 1 || entries[0].Marker != MarkerPythonPickle {
			t.Fatalf("body %q produced %+v, want pickle marker", body, entries)
		}
	}
}

// One invalid percent escape elsewhere must not blind the decoded
// pass; a protocol-relative URL templates without a forged scheme,
// and default-port/trailing-dot hosts group together.
func TestHardeningPercentDecodeAndEndpointGrouping(t *testing.T) {
	entries := hardeningMarkers(t, `a=%zz&data=O%3A8%3A%22stdClass%22%3A0%3A%7B%7D`)
	if len(entries) != 1 || entries[0].Marker != MarkerPHPSerializedObject {
		t.Fatalf("entries = %+v, want php marker despite %%zz sibling", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "POST", "//api.example.test/load", 200, phpObject),
		ex("alice", "POST", "https://api.example.test:443/load", 200, phpObject),
		ex("alice", "POST", "https://api.example.test./load", 200, phpObject),
	})
	// Protocol-relative is its own endpoint; the two https
	// spellings are one group with two hits.
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 groups", entries)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Endpoint, "://") {
			t.Fatalf("forged scheme in endpoint %q", e.Endpoint)
		}
		if e.Endpoint == "https://api.example.test/load" && e.Hits != 2 {
			t.Fatalf("https group = %+v, want 2 hits", e)
		}
	}
}

// Huge bodies stay bounded and quiet when benign.
func TestHardeningHugeBody(t *testing.T) {
	body := `{"data":"` + strings.Repeat("A", 2<<20) + `"}`
	if entries := hardeningMarkers(t, body); len(entries) != 0 {
		t.Fatalf("huge benign body produced %+v", entries)
	}
	body = strings.Repeat("x", 1<<20) + " " + phpObject
	if entries := hardeningMarkers(t, body); len(entries) != 1 {
		t.Fatalf("huge body with marker produced %+v", entries)
	}
}
