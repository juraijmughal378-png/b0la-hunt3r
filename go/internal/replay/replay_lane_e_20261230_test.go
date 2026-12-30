package replay

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-30 lane E: carrier gates judged exact credential
// names (access_key/secret_key/session_token/api_secret/
// bearer_token and bare key/pass slipped), snake_case body
// fields only (camelCase authToken/clientSecret/privateKey
// and form api-key=/jsessionid= slipped), the destructive
// dispatch only in the URL (action=delete in a body rode a
// safe GET), persisted GraphQL only inside extensions
// (persistedQuery/sha256Hash parameters slipped), XML
// tunnels only in plain spelling (CDATA and character
// references slipped), no YAML tunnel at all, and identity
// labels only against a short confusable map with no
// NFC/NFD folding (Cyrillic Вob and NFD alicé replayed the
// owner's own recording). login-as/make-admin named a
// write no single destructive word covers.
func TestLaneE20261230CarriersRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	fake := strings.Join([]string{"fake", "value", "30"}, "-")
	paths := []string{
		"/api/notes/1?access_key=" + fake,
		"/api/notes/1?secret_key=" + fake,
		"/api/notes/1?session_token=" + fake,
		"/api/notes/1?api_secret=" + fake,
		"/api/notes/1?bearer_token=" + fake,
		"/api/notes/1?key=" + fake,
		"/api/notes/1?pass=" + fake,
		"/graphql?persistedQuery=" + fake,
		"/graphql?persisted_query=" + fake,
		"/graphql?sha256Hash=" + fake,
		"/api/users/1/login-as",
		"/api/users/1/make-admin",
	}
	for _, p := range paths {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err == nil {
			t.Errorf("carrier %s replayed, want refusal", p)
		}
	}
	bodies := []string{
		`{"authToken":"` + fake + `"}`,
		`{"refreshToken":"` + fake + `"}`,
		`{"clientSecret":"` + fake + `"}`,
		`{"privateKey":"` + fake + `"}`,
		"api-key=" + fake,
		"jsessionid=" + fake,
		"accessToken=" + fake,
		"action=delete&id=1",
		`{"action":"delete","id":1}`,
		"--b\r\nContent-Disposition: form-data; name=\"action\"\r\n\r\ndelete\r\n--b--\r\n",
		"<request><action>delete</action></request>",
		"<request><_method><![CDATA[DELETE]]></_method></request>",
		"<request><_method>DEL&#69;TE</_method></request>",
		"_method: DELETE",
		"api_key: " + fake,
		"action: delete",
		`<request _method="DELETE"/>`,
		`<request action="delete"/>`,
		`<request api_key="` + fake + `"/>`,
		"{'api_key':'" + fake + "'}",
	}
	for _, body := range bodies {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob); err == nil {
			t.Errorf("carrier body %q replayed, want refusal", body)
		}
	}
	// Identity confusion spellings.
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "Bob", Method: "GET", URL: srv.URL + "/api/notes/1",
	}, models.Identity{Label: "Вob"}); err == nil {
		t.Error("Cyrillic-Ve Bob replayed Bob's recording, want refusal")
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alicé", Method: "GET", URL: srv.URL + "/api/notes/1",
	}, models.Identity{Label: "alice\u0301"}); err == nil {
		t.Error("NFD alicé replayed NFC recording, want refusal")
	}
	if hits.Load() != 0 {
		t.Fatalf("carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: benign lookalike names, safe
	// dispatch values, the bare login/admin pages, a
	// benign GraphQL read and a genuinely different
	// identity still replay.
	for _, p := range []string{
		"/api/notes/1?monkey=banana&page=2",
		"/api/notes/1?passage=hello",
		"/api/notes/1?action=view",
		"/login",
		"/admin/users/1",
		"/graphql?query=query%7Bme%7D",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign read %s refused: %v", p, err)
		}
	}
	for _, body := range []string{
		"action=view&id=1",
		`{"action":"view","id":1}`,
		"_method: GET",
		`{"note":"hello"}`,
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob); err != nil {
			t.Errorf("benign body %q refused: %v", body, err)
		}
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alicé", Method: "GET", URL: srv.URL + "/api/notes/1",
	}, models.Identity{Label: "bob"}); err != nil {
		t.Errorf("distinct identity refused: %v", err)
	}
}
