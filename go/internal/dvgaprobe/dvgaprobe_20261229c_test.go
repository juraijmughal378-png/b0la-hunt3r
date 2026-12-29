package dvgaprobe

// Lane BD third pass 2026-12-29: identity header names
// differing only by '-' vs '_' (or '.') were treated as
// distinct auth material. CGI/PHP-style stacks fold
// those separators to one server variable, so owner
// "X-Auth-Token: tok" and accessed-as
// "X_Auth_Token: tok" can be one account with two
// labels — a manufactured cross-account confirmation.
// Duplicate spellings inside one identity were likewise
// accepted, leaving which value the app sees ambiguous.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

func TestLaneBD20261229cHeaderSeparatorSpellingsOneAccount(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errors":[{"message":"nope"}]}`))
	}))
	defer srv.Close()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	cfg := func(owner, as map[string]string) Config {
		return Config{
			Endpoint: srv.URL,
			Owner:    Identity{Label: "alice", Headers: owner},
			As:       Identity{Label: "bob", Headers: as},
			Marker:   marker,
		}
	}

	for name, pair := range map[string][2]map[string]string{
		"underscore twin": {{"X-Auth-Token": "tok123"}, {"X_Auth_Token": "tok123"}},
		"dot twin":        {{"X.Auth.Token": "tok123"}, {"X-Auth-Token": "tok123"}},
		"duplicate in one": {
			{"X-Auth": "aaa", "X_Auth": "bbb"},
			{"Authorization": "Bearer other"},
		},
	} {
		before := hits.Load()
		if _, err := Run(context.Background(), cfg(pair[0], pair[1])); err == nil {
			t.Errorf("%s: Run accepted separator-twin identities", name)
		}
		if got := hits.Load(); got != before {
			t.Errorf("%s: Run sent %d requests before refusing", name, got-before)
		}
	}

	// Positive control: genuinely distinct tokens under
	// separator-variant names still reach the endpoint
	// (and fail there on schema, not on identity).
	before := hits.Load()
	_, err = Run(context.Background(), cfg(
		map[string]string{"X-Auth-Token": "tok-alice"},
		map[string]string{"X_Auth_Token": "tok-bob"},
	))
	if err == nil {
		t.Fatal("control Run unexpectedly succeeded against error fake")
	}
	if hits.Load() == before {
		t.Errorf("control identities refused before traffic: %v", err)
	}
}
