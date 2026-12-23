package session

// Adversarial review, 2026-12-23 (lane L): a session label
// containing whitespace ("alice bob") passed validation but
// the recorder normalises labels to their first field, so
// two distinct session identities ("alice" and "alice bob")
// merged into one recorded identity — cross-identity
// misattribution. The manager also held the caller's scope
// and transport by reference, so post-construction mutation
// could widen or reroute logins.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

func TestHardening20261223WhitespaceLabelsRefused(t *testing.T) {
	for _, label := range []string{"alice bob", "alice\tbob", "alice\u00a0bob", "alice\nbob"} {
		flow := LoginFlow{Label: label, LoginURL: "http://127.0.0.1/login",
			TokenJSONPath: "token", HeaderName: "Authorization"}
		if err := flow.Validate(); err == nil {
			t.Errorf("label %q accepted; recorder would merge it into %q",
				label, strings.Fields(label)[0])
		}
	}
	if _, err := ParseCredentials(map[string]any{
		"credentials": map[string]any{
			"alice bob": map[string]any{"email": "a@lab.local", "password": "x"},
		},
	}); err == nil {
		t.Error("credentials label with whitespace accepted")
	}
	// Ordinary labels still validate.
	flow := LoginFlow{Label: "alice-1_2", LoginURL: "http://127.0.0.1/login",
		TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := flow.Validate(); err != nil {
		t.Errorf("ordinary label refused: %v", err)
	}
}

func TestHardening20261223ManagerSnapshotsScopeAndTransport(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"token":"tok-alice"}`)
	}))
	defer srv.Close()
	flow := LoginFlow{Label: "alice", LoginURL: srv.URL + "/login",
		TokenJSONPath: "token", HeaderName: "Authorization", BearerPrefix: true}
	creds := Credentials{Email: "alice@lab.local", Password: "lab-pass"}

	// Scope widened after manager construction must not
	// authorise a login the snapshot refused.
	caller := scope.NewScope()
	m := NewSessionManager(nil, caller)
	if err := m.Add(flow, creds); err != nil {
		t.Fatal(err)
	}
	caller.AllowedHosts["127.0.0.1"] = true
	if _, err := m.Login("alice"); err == nil {
		t.Fatal("post-construction scope mutation widened the manager")
	}
	if hits != 0 {
		t.Errorf("refused login contacted server %d times", hits)
	}

	// Transport rewired after construction must not reroute
	// the manager's logins.
	transport := &http.Transport{Proxy: nil}
	m2 := NewSessionManager(&http.Client{Transport: transport}, scope.DefaultScope())
	if err := m2.Add(flow, creds); err != nil {
		t.Fatal(err)
	}
	transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, errors.New("rerouted")
	}
	id, err := m2.Login("alice")
	if err != nil {
		t.Fatalf("post-construction transport mutation rerouted login: %v", err)
	}
	if id.AuthHeaders["Authorization"] != "Bearer tok-alice" {
		t.Errorf("identity = %+v", id)
	}
}
