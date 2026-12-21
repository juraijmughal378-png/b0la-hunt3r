package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 35 (extra, reviewer second pass): encoding
// layers internal/xxe already read but deserial did not, and
// lookalikes a decoder would not read as a marker.

// A JSON decoder unwraps the simple escapes too, not only
// \uXXXX: \/ hides a .NET token's slashes and a YAML tag's
// separators. An HTML-entity or UTF-16 spelling is likewise
// the same field after the stack unwraps it (xxe parity).
func TestWave35JSONSimpleEscapesHTMLAndUTF16(t *testing.T) {
	utf16 := func(s string, be bool) string {
		var b strings.Builder
		if be {
			b.WriteString("\xfe\xff")
		} else {
			b.WriteString("\xff\xfe")
		}
		for _, r := range s {
			if be {
				b.WriteByte(byte(r >> 8))
				b.WriteByte(byte(r))
			} else {
				b.WriteByte(byte(r))
				b.WriteByte(byte(r >> 8))
			}
		}
		return b.String()
	}
	for name, body := range map[string]string{
		"json slash dotnet": `{"data":"AAEAAAD\/\/\/\/\/AQAAAAAAAAAM"}`,
		"json slash yaml":   `{"data":"!!python\/object\/apply:os.system"}`,
		"html php":          `data=O:8:&quot;stdClass&quot;:0:{}`,
		"html yaml":         `data=&#33;&#33;python/object/apply:os.system`,
		"utf16le php":       utf16(`O:8:"stdClass":0:{}`, false),
		"utf16be yaml":      utf16("value: !!python/object/apply:os.system\n", true),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"json slash prose": `{"note":"a\/b and c\td"}`,
		"html benign":      `data=&quot;hello&quot; &amp; goodbye`,
		"utf16 benign":     utf16(`{"note":"hello"}`, false),
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s: want quiet, got %+v", name, entries)
		}
	}
}

// An underscore glues an identifier, so a hex magic behind
// one is a name, not a stream; a YAML tag glued to a plain
// scalar is scalar text; and a PHP object whose property
// block never closes is a fragment unserialize rejects.
// The same shapes at a real boundary still inventory.
func TestWave35LookalikesStayQuiet(t *testing.T) {
	for name, body := range map[string]string{
		"java hex underscore":   `{"id":"_aced000573720011"}`,
		"dotnet hex underscore": `{"id":"_0001000000ffffffff01"}`,
		"yaml glued scalar":     "value: x!!python/object/apply:os.system\n",
		"yaml triple bang":      "value: !!!python/object/apply:os.system\n",
		"php truncated":         `O:8:"stdClass":0:{`,
		"php truncated props":   `O:8:"stdClass":1:{s:2:"id";i:7;`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 0 {
			t.Fatalf("%s: want quiet, got %+v", name, entries)
		}
	}
	for name, body := range map[string]string{
		"java hex":     `{"data":"aced0005737200116a617661"}`,
		"yaml tag":     "value: !!python/object/apply:os.system\n",
		"php complete": `O:8:"stdClass":1:{s:2:"id";i:7;}`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/load", 200, body),
		})
		if len(entries) != 1 {
			t.Fatalf("%s: want 1 entry, got %+v", name, entries)
		}
	}
}
