package xxe

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were only the sort's
// method/endpoint/marker tiebreaks, onlyRefused's empty
// list, and detectMarkers' empty body.
func TestOnlyRefusedEmpty(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty status list must not be only-refused")
	}
	if !onlyRefused([]int{400, 403, 404}) {
		t.Fatalf("all-4xx must be only-refused")
	}
}

func TestDetectMarkersEmpty(t *testing.T) {
	if got := detectMarkers(""); got != nil {
		t.Fatalf("empty body = %v, want nil", got)
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	entity := `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root>&x;</root>`
	dtd := `<!DOCTYPE root SYSTEM "https://example.test/x.dtd"><root/>`
	entries := Analyze([]models.Exchange{
		// Same verdict (served), same method: endpoint
		// decides first.
		ex("alice", "POST", "https://api.example.test/z/import", 200, entity),
		ex("alice", "POST", "https://api.example.test/a/import", 200, dtd),
		// Same endpoint and method as the second, other
		// marker: marker order decides (dtd < entity
		// alphabetically: "xml_external_dtd" <
		// "xml_external_entity").
		ex("alice", "POST", "https://api.example.test/a/import", 200, entity),
		// Same endpoint and marker as the second, other
		// method: method order decides.
		ex("alice", "GET", "https://api.example.test/a/import?x=1", 200, dtd),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4: %+v", len(entries), entries)
	}
	if entries[0].Method != "GET" || entries[0].Marker != MarkerXMLExternalDTD {
		t.Fatalf("first = %+v", entries[0])
	}
	if entries[1].Method != "POST" || entries[1].Marker != MarkerXMLExternalDTD {
		t.Fatalf("second = %+v", entries[1])
	}
	if entries[2].Method != "POST" || entries[2].Marker != MarkerXMLExternalEntity {
		t.Fatalf("third = %+v", entries[2])
	}
	if entries[3].Endpoint != "https://api.example.test/z/import" {
		t.Fatalf("fourth = %+v", entries[3])
	}
}
