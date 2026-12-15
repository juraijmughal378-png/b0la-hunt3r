package replayplan

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func owner(method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method, URL: url, Status: 200}
}

func names(checks []DraftCheck) []string {
	out := make([]string, len(checks))
	for i, c := range checks {
		out[i] = c.Name
	}
	return out
}

func TestDraftNumericID(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api/notes/42"),
	}, "alice")
	wantNames := []string{"read-notes-{id}", "put-notes-{id}", "patch-notes-{id}", "delete-notes-{id}"}
	if got := names(checks); !reflect.DeepEqual(got, wantNames) {
		t.Fatalf("names = %v, want %v", got, wantNames)
	}

	read := checks[0]
	if read.Kind != "read" || read.ReadURL != "https://lab.example/api/notes/42" {
		t.Errorf("read check = %+v", read)
	}
	if read.WriteMethod != "" || read.WriteURL != "" || read.RestoreURL != "" {
		t.Errorf("read check carries write fields: %+v", read)
	}

	for i, method := range []string{"PUT", "PATCH", "DELETE"} {
		c := checks[i+1]
		if c.Kind != "write" || c.WriteMethod != method {
			t.Errorf("check %d kind/method = %q/%q, want write/%s", i+1, c.Kind, c.WriteMethod, method)
		}
		if c.ReadURL != "https://lab.example/api/notes/42" || c.WriteURL != c.ReadURL {
			t.Errorf("check %d URLs = %q / %q", i+1, c.ReadURL, c.WriteURL)
		}
		if c.RestoreMethod != "PUT" || c.RestoreURL != c.ReadURL {
			t.Errorf("check %d restore = %s %q, want PUT on the object URL", i+1, c.RestoreMethod, c.RestoreURL)
		}
		if !strings.Contains(c.RestoreBody, "{{marker}}") {
			t.Errorf("check %d restore body %q does not re-plant the marker", i+1, c.RestoreBody)
		}
		if strings.Contains(c.WriteBody, "marker") {
			t.Errorf("check %d write body %q must never carry the marker", i+1, c.WriteBody)
		}
		if c.MarkerFile != "" {
			t.Errorf("check %d marker_file = %q, want empty draft", i+1, c.MarkerFile)
		}
	}
	if checks[1].WriteBody == "" || checks[2].WriteBody == "" {
		t.Errorf("PUT/PATCH write bodies must be placeholders, got %q / %q",
			checks[1].WriteBody, checks[2].WriteBody)
	}
	if checks[3].WriteBody != "" {
		t.Errorf("DELETE write body = %q, want empty", checks[3].WriteBody)
	}
}

func TestDraftIDShapes(t *testing.T) {
	for _, url := range []string{
		"https://lab.example/api/notes/7",
		"https://lab.example/api/notes/550e8400-e29b-41d4-a716-446655440000",
		"https://lab.example/api/notes/550E8400-E29B-41D4-A716-446655440000",
		"https://lab.example/api/notes/01ARZ3NDEKTSV4RRFFQ69G5FAV", // ULID
		"https://lab.example/api/notes/507f1f77bcf86cd799439011",   // ObjectId
		"https://lab.example/api/notes/V1StGXR8_Z5jdHi6B-myT",      // nanoid-style
		"https://lab.example/api/notes/42.json",
		"/api/notes/42", // relative recording kept verbatim
	} {
		checks := Draft([]models.Exchange{owner("GET", url)}, "alice")
		if len(checks) != 4 {
			t.Errorf("%s: got %d checks, want 4", url, len(checks))
			continue
		}
		if checks[0].ReadURL != url {
			t.Errorf("%s: concrete URL not kept, got %q", url, checks[0].ReadURL)
		}
	}
}

func TestDraftSkips(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "bob", Method: "GET", URL: "https://lab.example/api/notes/42"}, // non-owner
		owner("GET", "https://lab.example/api/notes"),                                  // no id
		owner("GET", "https://lab.example/api/notes/recent"),                           // word, not id
		owner("GET", "https://lab.example/api/authentication-settings"),                // long word, no digit
		owner("GET", "https://lab.example/api/notes/abc123"),                           // short token
		owner("POST", "https://lab.example/api/login/42"),                              // login path
		owner("POST", "https://lab.example/api/auth/token/42"),                         // auth path
		owner("GET", "https://lab.example/oauth2/callback/42"),                         // oauth path
		owner("POST", "https://lab.example/api/reset-password/42"),                     // password path
		owner("GET", "https://lab.example/"),                                           // root
		owner("GET", ""),                                                               // empty
		owner("GET", "://not a url"),                                                   // unparseable
	}
	if checks := Draft(exchanges, "alice"); len(checks) != 0 {
		t.Errorf("got %d checks %v, want none", len(checks), names(checks))
	}
	if checks := Draft(exchanges, ""); len(checks) != 0 {
		t.Errorf("empty owner: got %d checks, want none", len(checks))
	}
	if checks := Draft(nil, "alice"); len(checks) != 0 {
		t.Errorf("nil exchanges: got %d checks, want none", len(checks))
	}
}

func TestDraftDeduplicatesByTemplate(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api/notes/42"),
		owner("PUT", "https://lab.example/api/notes/42"),    // same object, other method
		owner("GET", "https://lab.example/api/notes/43"),    // same template, other id
		owner("DELETE", "https://lab.example/api/notes/44"), // ditto
		owner("GET", "https://lab.example/api/users/7/notes/42"),
		owner("GET", "https://lab.example/api/users/8/notes/99"), // nested template dedupe
	}, "alice")
	wantNames := []string{
		"read-notes-{id}", "put-notes-{id}", "patch-notes-{id}", "delete-notes-{id}",
		"read-notes-{id}-2", "put-notes-{id}-2", "patch-notes-{id}-2", "delete-notes-{id}-2",
	}
	if got := names(checks); !reflect.DeepEqual(got, wantNames) {
		t.Fatalf("names = %v, want %v", got, wantNames)
	}
	// First concrete URL wins for each template.
	if checks[0].ReadURL != "https://lab.example/api/notes/42" {
		t.Errorf("first template URL = %q", checks[0].ReadURL)
	}
	if checks[4].ReadURL != "https://lab.example/api/users/7/notes/42" {
		t.Errorf("nested template URL = %q", checks[4].ReadURL)
	}
}

func TestDraftOrderAndDistinctTemplates(t *testing.T) {
	exchanges := []models.Exchange{
		owner("GET", "https://lab.example/api/docs/9"),
		owner("GET", "https://lab.example/api/notes/42"),
		owner("GET", "https://other.example/api/notes/42"), // other host: distinct
		owner("GET", "https://lab.example/v2/notes/42"),    // other prefix: distinct, name clash
	}
	first := Draft(exchanges, "alice")
	second := Draft(exchanges, "alice")
	if !reflect.DeepEqual(first, second) {
		t.Fatal("Draft is not deterministic for the same input")
	}
	wantNames := []string{
		"read-docs-{id}", "put-docs-{id}", "patch-docs-{id}", "delete-docs-{id}",
		"read-notes-{id}", "put-notes-{id}", "patch-notes-{id}", "delete-notes-{id}",
		"read-notes-{id}-2", "put-notes-{id}-2", "patch-notes-{id}-2", "delete-notes-{id}-2",
		"read-notes-{id}-3", "put-notes-{id}-3", "patch-notes-{id}-3", "delete-notes-{id}-3",
	}
	if got := names(first); !reflect.DeepEqual(got, wantNames) {
		t.Errorf("names = %v, want %v", got, wantNames)
	}
	seen := map[string]bool{}
	for _, c := range first {
		if seen[c.Name] {
			t.Errorf("duplicate check name %q", c.Name)
		}
		seen[c.Name] = true
	}
}

func TestDraftNameFromPath(t *testing.T) {
	for url, want := range map[string]string{
		"https://lab.example/api/User_Profiles/42":       "read-user-profiles-{id}",
		"https://lab.example/42":                         "read-object-{id}",
		"https://lab.example/api/notes/42/comments":      "read-notes-{id}",
		"https://lab.example/api/notes/42/comments/9":    "read-comments-{id}",
		"https://lab.example/api/author/42":              "read-author-{id}", // not an auth path
		"https://lab.example/api/notes/42?expand=author": "read-notes-{id}",
	} {
		checks := Draft([]models.Exchange{owner("GET", url)}, "alice")
		if len(checks) != 4 || checks[0].Name != want {
			t.Errorf("%s: names = %v, want first %q", url, names(checks), want)
		}
	}
}

func TestDraftCheckJSONTags(t *testing.T) {
	checks := Draft([]models.Exchange{
		owner("GET", "https://lab.example/api/notes/42"),
	}, "alice")
	raw, err := json.Marshal(checks[1]) // PUT write check
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{
		"name", "kind", "read_url", "write_method", "write_url",
		"write_body", "restore_method", "restore_url", "restore_body",
	} {
		if _, ok := fields[key]; !ok {
			t.Errorf("marshalled check %s missing key %q", raw, key)
		}
	}
	if _, ok := fields["marker_file"]; ok {
		t.Errorf("empty marker_file must be omitted: %s", raw)
	}
	if fields["restore_body"] != `{"title":"{{marker}}"}` {
		t.Errorf("restore_body = %v", fields["restore_body"])
	}
}
