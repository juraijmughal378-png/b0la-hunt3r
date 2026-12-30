package recorder

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane CC (wave 11, second pass): the bare
// refresh/access pair (the SimpleJWT login response shape)
// exported verbatim — credentialKey knew refresh_token and
// access_token (token segment) but not the bare fields, in
// the URL, a JSON body, or any text carrier shape.
func TestLaneCC20261230BareRefreshAccessExportRedacted(t *testing.T) {
	fake := strings.Join([]string{"fake", "value", "cc"}, "-")
	path := filepath.Join(t.TempDir(), "recording.json")
	err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL:          "https://127.0.0.1/api/notes/1?refresh=" + fake + "&access=" + fake + "&view=full",
		Status:       200,
		RequestBody:  `{"refresh":"` + fake + `","access":"` + fake + `","note":"keepme"}`,
		ResponseBody: "refresh: " + fake + "\n<access>" + fake + "</access>",
	}}, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), fake) {
		t.Errorf("export leaked bare refresh/access value: %s", raw)
	}
	// Positive controls: benign fields survive byte-for-byte.
	for _, keep := range []string{"view=full", "keepme"} {
		if !strings.Contains(string(raw), keep) {
			t.Errorf("export dropped benign %q: %s", keep, raw)
		}
	}
}
