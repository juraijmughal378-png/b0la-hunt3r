package session

import (
	"errors"
	"net/http"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage tests for the branches the main suite does
// not reach: manager labels, duplicate/unknown labels,
// LoginAll stopping at the first failure, and
// EnsureFresh error paths.

func TestLabelsSorted(t *testing.T) {
	m := NewSessionManager(nil, labScope(nil))
	for _, label := range []string{"zebra", "alice", "mike"} {
		f := LoginFlow{Label: label, LoginURL: "http://127.0.0.1/login", TokenJSONPath: "token", HeaderName: "Authorization"}
		// Distinct account per label: same email on one
		// host is one principal (wave5-K).
		creds := Credentials{Email: label + "@lab.local", Password: "secret"}
		if err := m.Add(f, creds); err != nil {
			t.Fatal(err)
		}
	}
	got := m.Labels()
	if len(got) != 3 || got[0] != "alice" || got[1] != "mike" || got[2] != "zebra" {
		t.Fatalf("labels=%v want sorted", got)
	}
}

func TestAddDuplicateAndInvalid(t *testing.T) {
	m := NewSessionManager(nil, labScope(nil))
	f := LoginFlow{Label: "alice", LoginURL: "http://127.0.0.1/login", TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := m.Add(f, labCreds()); err != nil {
		t.Fatal(err)
	}
	if err := m.Add(f, labCreds()); err == nil {
		t.Fatalf("duplicate label accepted")
	} else {
		var le *LoginError
		if !errors.As(err, &le) || le.Reason != "duplicate session label" {
			t.Fatalf("duplicate error: %v", err)
		}
	}
	// Invalid flow stores nothing: the label stays unknown.
	bad := LoginFlow{Label: "bad", LoginURL: "", TokenJSONPath: "token", HeaderName: "Authorization"}
	if err := m.Add(bad, labCreds()); err == nil {
		t.Fatalf("invalid flow accepted")
	}
	if _, err := m.Login("bad"); err == nil {
		t.Fatalf("invalid flow logged in")
	}
}

func TestLoginUnknownLabel(t *testing.T) {
	m := NewSessionManager(nil, labScope(nil))
	if _, err := m.Login("ghost"); err == nil {
		t.Fatalf("unknown label logged in")
	} else {
		var le *LoginError
		if !errors.As(err, &le) || le.Reason != "unknown session label" {
			t.Fatalf("unknown-label error: %v", err)
		}
	}
}

func TestLoginAllStopsAtFirstFailure(t *testing.T) {
	good := newFakeLoginServer(t, "token", "tok-good")
	defer good.server.Close()
	bad := newFakeLoginServer(t, "token")
	defer bad.server.Close()
	bad.status = http.StatusUnauthorized
	bad.body = `{"message":"bad credentials"}`
	// The bad server rejects the lab credentials, so its
	// login fails even with the right password.
	m := NewSessionManager(nil, labScope(nil))
	if err := m.Add(LoginFlow{Label: "aaa", LoginURL: good.server.URL + "/login", TokenJSONPath: "token", HeaderName: "Authorization"}, labCreds()); err != nil {
		t.Fatal(err)
	}
	bbbCreds := Credentials{Email: "bob@lab.local", Password: "secret"}
	if err := m.Add(LoginFlow{Label: "bbb", LoginURL: bad.server.URL + "/login", TokenJSONPath: "token", HeaderName: "Authorization"}, bbbCreds); err != nil {
		t.Fatal(err)
	}
	if err := m.LoginAll(); err == nil {
		t.Fatalf("LoginAll passed with a failing label")
	}
	// The label before the failure stays logged in.
	if _, ok := m.Identity("aaa"); !ok {
		t.Fatalf("aaa session lost after bbb failure")
	}
	if _, ok := m.Identity("bbb"); ok {
		t.Fatalf("bbb session stored after failure")
	}
}

func TestEnsureFreshErrorPaths(t *testing.T) {
	good := newFakeLoginServer(t, "token", "tok-1")
	defer good.server.Close()
	m := NewSessionManager(nil, labScope(nil))
	if err := m.Add(crapiFlow(good.server), labCreds()); err != nil {
		t.Fatal(err)
	}
	// Unknown label.
	if _, _, err := m.EnsureFresh("ghost", func(models.Identity) (int, error) { return 200, nil }); err == nil {
		t.Fatalf("unknown label passed EnsureFresh")
	}
	// No live session yet.
	if _, _, err := m.EnsureFresh("alice", func(models.Identity) (int, error) { return 200, nil }); err == nil {
		t.Fatalf("missing session passed EnsureFresh")
	}
	// Probe error propagates.
	if _, err := m.Login("alice"); err != nil {
		t.Fatal(err)
	}
	wantErr := errors.New("probe down")
	if _, _, err := m.EnsureFresh("alice", func(models.Identity) (int, error) { return 0, wantErr }); !errors.Is(err, wantErr) {
		t.Fatalf("probe error: %v", err)
	}
	// Non-401 status returns the current identity,
	// refreshed=false.
	id, refreshed, err := m.EnsureFresh("alice", func(models.Identity) (int, error) { return 200, nil })
	if err != nil || refreshed || id.Label != "alice" {
		t.Fatalf("200 probe: id=%+v refreshed=%v err=%v", id, refreshed, err)
	}
}

func TestLoginErrorShapes(t *testing.T) {
	withStatus := &LoginError{Label: "alice", Status: 401, Reason: "bad credentials"}
	if got := withStatus.Error(); got != "login for identity 'alice' failed: bad credentials (status 401)" {
		t.Fatalf("error: %s", got)
	}
	plain := &LoginError{Label: "alice", Reason: "no token"}
	if got := plain.Error(); got != "login for identity 'alice' failed: no token" {
		t.Fatalf("error: %s", got)
	}
}
