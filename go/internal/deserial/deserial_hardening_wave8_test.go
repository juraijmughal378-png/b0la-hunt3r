package deserial

import (
	"encoding/base64"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 8 (extra): encodings a receiving stack
// unwraps before the marker reaches a decoder, and marker
// spellings the inventory missed.

// A JSON decoder unwraps \uXXXX escapes before the app
// sees the string, so a marker spelled with them is the
// same marker (internal/xxe already reads this layer).
// A second percent-decoding pass likewise: a field the
// stack decodes twice is not invisible for being encoded
// twice. Lookalikes stay quiet after decoding too.
func TestWave8JSONUnicodeAndDoublePercent(t *testing.T) {
	for name, body := range map[string]string{
		"json unicode php":    `{"data":"\u004f:8:\"stdClass\":0:{}"}`,
		"json unicode java":   `{"data":"\u0072O0ABXNyABFqYXZhLmxhbmcu"}`,
		"json unicode yaml":   `{"data":"\u0021\u0021python/object/apply:os.system"}`,
		"json unicode dotnet": `{"__type":"System.Runtime.Serialization.Formatters.Binary.Binary\u0046ormatter"}`,
		"double pct php":      `data=O%253A8%253A%2522stdClass%2522%253A0%253A%257B%257D`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"json unicode lying php": `{"data":"\u004f:9:\"stdClass\":0:{}"}`,
		"json unicode prose":     `{"note":"the \u0072O0AB prefix"}`,
		"double pct benign":      `data=hello%2520world`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s: want quiet, got %+v", name, entries)
		}
	}
}

// PHP's Serializable form C:<len>:"<class>":<datalen>:{…}
// rebuilds an object through unserialize just as O: does,
// and a hex stream may carry a 0x prefix. The declared
// class-name length is still checked, and the 0x must sit
// at a token boundary.
func TestWave8PHPSerializableAndHexPrefix(t *testing.T) {
	for name, body := range map[string]string{
		"php C":        `C:11:"ArrayObject":0:{}`,
		"php C nested": `a:1:{i:0;C:11:"ArrayObject":0:{}}`,
		"java 0x hex":  `{"data":"0xaced0005737200116a617661"}`,
		"dotnet 0x":    `{"data":"0x0001000000ffffffff01"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"php C lying len": `C:9:"ArrayObject":0:{}`,
		"php C prose":     `note C:11:"ArrayObject" mentioned`,
		"java glued 0x":   `{"id":"x0xaced000573720011"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s: want quiet, got %+v", name, entries)
		}
	}
}

// Protocol-0 GLOBAL of the other classic reconstruction
// modules (nt is os on Windows; codecs.encode, commands,
// pty and webbrowser are the textbook gadget shapes) is
// the same strong prefix as cos/subprocess, raw and
// base64-carried.
func TestWave8PickleGlobalModules(t *testing.T) {
	for _, body := range []string{
		"cnt\nsystem\np0\n.",
		"ccodecs\nencode\np0\n.",
		"ccommands\ngetoutput\np0\n.",
		"cpty\nspawn\np0\n.",
		"cwebbrowser\nopen\np0\n.",
		`{"data":"` + base64.StdEncoding.EncodeToString(
			[]byte("cnt\nsystem\np0\n.")) + `"}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 1 || entries[0].Marker != MarkerPythonPickle {
			t.Fatalf("body %q: want pickle marker, got %+v", body, entries)
		}
	}
	// An arbitrary module name in prose shape stays quiet:
	// detection stays conservative beyond the known list.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/load", 200,
			"cmyapp\nmodels\n"),
	})
	if len(entries) != 0 {
		t.Fatalf("generic GLOBAL prose counted: %+v", entries)
	}
}
