package replay

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 adversarial wave B: destructive-action and
// recorded-credential carriers added 2026-12-27 matched only
// whole lowercase words / exact parameter names / the first
// body occurrence, so camelCase action paths, array and
// alternate action parameters, alternate credential names,
// semicolon-separated credentials and a second credential
// field behind an empty first one all rode a safe GET replay
// (the owner's credential, or a write, as the other identity).

func TestReview20261228DestructiveCarrierSpellingsRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	paths := []string{
		"/api/deleteUser/1",
		"/api/users/1/deleteAccount",
		"/api/approveRequest/1",
		"/api/users/1?action[]=delete",
		"/api/users/1?cmd=delete",
		"/api/users/1?do=remove",
		"/api/users/1?_action=delete",
	}
	for _, p := range paths {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob)
		if err == nil {
			t.Errorf("destructive carrier %s replayed, want refusal", p)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("destructive carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: ordinary reads still replay, including
	// words that merely contain an action word as a substring
	// of a longer unrelated word.
	for _, p := range []string{
		"/api/users/1", "/api/deleted-items/1", "/api/editorial/1",
		"/api/users/1?action=view", "/api/users/1?cmd=list",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign read %s refused: %v", p, err)
		}
	}
}

func TestReview20261228CredentialCarrierSpellingsRefused(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	urls := []string{
		"/api/notes/1?auth_token=owner-secret-123",
		"/api/notes/1?refresh_token=owner-secret-123",
		"/api/notes/1?client_secret=owner-secret-123",
		"/api/notes/1?x-api-key=owner-secret-123",
		"/api/notes/1?api_key[]=owner-secret-123",
		"/api/notes/1?session_id=owner-secret-123",
		"/api/notes/1?x=1;api_key=owner-secret-123",
		"/api/notes/1;api%5fkey=owner-secret-123",
	}
	for _, p := range urls {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob)
		if err == nil {
			t.Errorf("credential carrier %s replayed, want refusal", p)
		}
	}
	bodies := []string{
		`{"token":"","token":"owner-secret-123"}`,
		`{"tok\u0065n":"owner-secret-123"}`,
		`{"auth_token":"owner-secret-123"}`,
		"api_key=&api_key=owner-secret-123",
		"<request><password>owner-secret-123</password></request>",
		"--b\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nowner-secret-123\r\n--b--\r\n",
	}
	for _, body := range bodies {
		_, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/api/notes/1", RequestBody: body,
		}, bob)
		if err == nil {
			t.Errorf("credential body %q replayed, want refusal", body)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("credential carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls: empty credential fields and ordinary
	// parameters/fields still replay.
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1?page=2&token=",
	}, bob); err != nil {
		t.Errorf("benign read refused: %v", err)
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: srv.URL + "/api/notes/1", RequestBody: `{"note":"hello","token":""}`,
	}, bob); err != nil {
		t.Errorf("benign body refused: %v", err)
	}
}

// Presigned-URL signatures and magic/invite path tokens are
// credential carriers too; confirm/unsubscribe/refund are
// destructive GET vocabulary; invisible format characters
// must not split one identity label into two.
func TestReview20261228PresignedMagicAndConfirmCarriers(t *testing.T) {
	var hits atomic.Int64
	srv := reviewServer(t, &hits)
	e := fastEngine()
	paths := []string{
		"/files/1?X-Amz-Credential=AKIDEXAMPLE&X-Amz-Signature=fixturesig123",
		"/files/1?signature=fixturesig123",
		"/magic/fixturesecret123",
		"/invite/fixturesecret123",
		"/token/fixturesecret123",
		"/confirm/fixturesecret123",
		"/unsubscribe/fixturesecret123",
		"/api/orders/1/refund",
		"/admin/purge",
		"/api/users/1?task=delete",
		"/api/users/1?deleteUser=1",
	}
	for _, p := range paths {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err == nil {
			t.Errorf("carrier %s replayed, want refusal", p)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("carriers sent %d requests, want 0", hits.Load())
	}
	// Positive controls.
	for _, p := range []string{"/api/users/1", "/api/users/1?task=list", "/files/1?page=2"} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + p,
		}, bob); err != nil {
			t.Errorf("benign %s refused: %v", p, err)
		}
	}
	// Invisible-character same-identity bypass.
	for _, label := range []string{"alice\u2060", "alice\u00ad", "alice\u061c"} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/api/notes/1",
		}, models.Identity{Label: label}); err == nil {
			t.Errorf("label %q replayed alice's recording, want same-identity refusal", label)
		}
	}
}
