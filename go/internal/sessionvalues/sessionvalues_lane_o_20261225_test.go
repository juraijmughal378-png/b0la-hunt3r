package sessionvalues

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"gopkg.in/yaml.v3"
)

// Lane O 2026-12-25: formatting a SessionValueStore
// printed every learned session value, and a short
// credential-bearing path segment ("alice:hunter2", also
// percent-encoded) printed verbatim in SourceEndpoint.
func TestStoreRedactedAndSourceSegment20261225(t *testing.T) {
	st := NewSessionValueStore()
	learned := st.Observe(models.Exchange{
		Method: "GET", URL: "http://lab.example/alice:hunter2/form",
		ResponseBody: `{"csrf_token":"csrfsecretvalue123"}`})
	if len(learned) != 1 {
		t.Fatalf("learned %v", learned)
	}
	if strings.Contains(learned[0].SourceEndpoint, "hunter2") {
		t.Errorf("source endpoint leaks segment credential: %s",
			learned[0].SourceEndpoint)
	}
	for _, out := range []string{
		st.String(), st.GoString(),
		func() string { b, _ := json.Marshal(st); return string(b) }(),
		func() string { b, _ := yaml.Marshal(st); return string(b) }(),
	} {
		if strings.Contains(out, "csrfsecretvalue123") {
			t.Errorf("store rendering leaks session value: %s", out)
		}
	}
	st2 := NewSessionValueStore()
	learned = st2.Observe(models.Exchange{
		Method: "GET", URL: "http://lab.example/alice%3Ahunter2/form",
		ResponseBody: `{"session_token_value":"v12345678"}`})
	if len(learned) != 1 {
		t.Fatalf("session_token_value not learned: %v", learned)
	}
	if strings.Contains(learned[0].SourceEndpoint, "hunter2") ||
		strings.Contains(learned[0].SourceEndpoint, "alice") {
		t.Errorf("encoded source segment not folded: %s",
			learned[0].SourceEndpoint)
	}
	if IsSessionField("token") || IsSessionField("auth_token") {
		t.Error("bare/auth token must stay non-session")
	}
}
