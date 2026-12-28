package deserial

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func review28Markers(body string) []Entry {
	return Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example/import", Status: 200, RequestBody: body}})
}

func review28Has(t *testing.T, body, marker string) {
	t.Helper()
	for _, e := range review28Markers(body) {
		if e.Marker == marker && e.Verdict == VerdictDeserializationMarkerServed {
			if strings.Contains(e.Detail(), "JdbcRowSetImpl") {
				t.Fatalf("detail leaked body: %s", e.Detail())
			}
			return
		}
	}
	t.Fatalf("body %q: no %s in %+v", body, marker, review28Markers(body))
}

// Ruby Marshal, JSON polymorphic type names, node-serialize
// functions and YAML ruby/java object tags rebuild types
// the same way the existing markers do.
func TestReview28MoreFormats(t *testing.T) {
	review28Has(t, "data=BAh7BzoLZXZpbCIHSSJ9", MarkerRubyMarshal)
	review28Has(t, "\x04\x08{\x06:\x0bevilI\x22\x07", MarkerRubyMarshal)
	review28Has(t, `{"@type":"com.sun.rowset.JdbcRowSetImpl","dataSourceName":"x"}`, MarkerJSONTypeName)
	review28Has(t, `{"@class":"com.example.Evil","x":1}`, MarkerJSONTypeName)
	review28Has(t, `{"$type":"System.Windows.Data.ObjectDataProvider, PresentationFramework","x":1}`, MarkerJSONTypeName)
	review28Has(t, `{"rce":"_$$ND_FUNC$$_function(){return 1}()"}`, MarkerNodeSerialize)
	review28Has(t, "--- !ruby/object:Gem::Requirement\nrequirements: []", MarkerYAMLObjectTag)
	review28Has(t, "!!com.example.Evil {x: 1}", MarkerYAMLObjectTag)
	// Benign controls: a plain @type word and a standard
	// YAML tag are not type-reconstruction markers.
	if entries := review28Markers(`{"@type":"Person","name":"alice"}`); len(entries) != 0 {
		t.Fatalf("benign @type: %+v", entries)
	}
	if entries := review28Markers("key: !!str value"); len(entries) != 0 {
		t.Fatalf("benign yaml tag: %+v", entries)
	}
}
