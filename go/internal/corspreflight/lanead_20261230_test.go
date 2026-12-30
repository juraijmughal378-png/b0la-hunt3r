package corspreflight

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane AD 2026-12-30 wave4: an origin element inside an XML
// comment or inside another element's CDATA text is not a
// parameter a server XML parser reads, so its value appearing
// in the response (e.g. a static link) must not mint an
// origin_param_reflected signal. A real origin element, an
// origin attribute and origin CDATA content still count.
func TestLaneADXMLCommentAndForeignCDATANotOrigin(t *testing.T) {
	for _, body := range []string{
		`<req><!-- <origin>https://evil.example</origin> --><x>1</x></req>`,
		`<req><!-- origin="https://evil.example" --><x>1</x></req>`,
		`<req><note><![CDATA[<origin>https://evil.example</origin>]]></note></req>`,
		`<req><!-- <origin>https://evil.example</origin>`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/echo", 200, body,
				"see https://evil.example for docs"),
		})
		for _, e := range entries {
			if e.Verdict == VerdictOriginParamReflected {
				t.Errorf("body %q: commented/CDATA origin minted reflected signal: %+v", body, e)
			}
		}
	}
	// Positive controls: real element, attribute, own CDATA.
	for _, body := range []string{
		`<req><origin>https://evil.example</origin></req>`,
		`<req origin="https://evil.example"></req>`,
		`<req><origin><![CDATA[https://evil.example]]></origin></req>`,
		`<req><!-- note --><origin>https://evil.example</origin></req>`,
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/echo", 200, body,
				"see https://evil.example for docs"),
		})
		found := false
		for _, e := range entries {
			if e.Verdict == VerdictOriginParamReflected {
				found = true
			}
		}
		if !found {
			t.Errorf("body %q: real origin reflection missed: %+v", body, entries)
		}
	}
}
