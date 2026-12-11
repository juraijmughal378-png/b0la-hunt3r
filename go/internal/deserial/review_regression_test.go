package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 self-review: hasRawPickle rescanned the rest of
// the body for a STOP byte at every candidate header,
// which is quadratic on a body full of header-shaped
// bytes with no STOP. This body must scan in linear time
// (the test completing at all is the assertion) and find
// no marker.
func TestRawPickleScanNotQuadratic(t *testing.T) {
	body := strings.Repeat("\x80\x02c", 200000)
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://api.example.test/load", RequestBody: body,
	}})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v, want none (no STOP opcode)", entries)
	}
	// And a real raw pickle after the noise is still found.
	entries = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://api.example.test/load", RequestBody: body + "\x80\x02}.",
	}})
	if len(entries) != 1 || entries[0].Marker != MarkerPythonPickle {
		t.Fatalf("entries = %+v, want one pickle marker", entries)
	}
}
