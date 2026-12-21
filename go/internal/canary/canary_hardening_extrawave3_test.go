package canary

import (
	"strings"
	"testing"
)

// Credential parameters beyond the original exact-name list
// — *_token / *_secret suffixes, camelCase, presigned-URL
// names, and matrix (';') parameters — must never be stored
// in an endpoint (or object id) that reports print.
func TestExtraWave3EndpointCredentialSpellings(t *testing.T) {
	endpoints := []string{
		"https://app.example.test/x?oauth_token=SECRET1",
		"https://app.example.test/x?session_token=SECRET2",
		"https://app.example.test/x?csrf_token=SECRET3",
		"https://app.example.test/x?X-Amz-Security-Token=SECRET4",
		"https://app.example.test/x?X-Amz-Credential=SECRET5",
		"https://app.example.test/x?accessToken=SECRET6",
		"https://app.example.test/x?clientSecret=SECRET7",
		"https://app.example.test/x?refreshToken=SECRET8",
		"https://app.example.test/x;token=SECRET9",
		"https://app.example.test/x;api_key=SECRET10",
		"https://app.example.test/x#session_token=SECRET11",
		"user:SECRET12@app.example.test/x",
	}
	for _, endpoint := range endpoints {
		r := NewRegistry()
		m, _ := Mint()
		err := r.Register(Canary{Marker: m, OwnerLabel: "alice", ObjectID: "42",
			SourceEndpoint: endpoint})
		if err == nil {
			t.Errorf("credential endpoint stored: %s", endpoint)
			continue
		}
		if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("error leaks credential: %v", err)
		}
		if r.Len() != 0 {
			t.Errorf("rejected endpoint stored anyway: %s", endpoint)
		}
	}
	// An object id carrying a credential URL is printed in
	// cleanup lists exactly like the endpoint.
	r := NewRegistry()
	m, _ := Mint()
	if err := r.Register(Canary{Marker: m, OwnerLabel: "alice",
		ObjectID: "https://user:SECRET13@app.example.test/x?token=SECRET14"}); err == nil {
		t.Fatal("credential object id stored")
	}
	// Benign lookalikes stay registrable: the credential
	// word must be the parameter's tail, not a prefix.
	for _, endpoint := range []string{
		"https://app.example.test/x?token_count=5&page=2",
		"https://app.example.test/x?monkey=banana&keyboard=us",
		"/api/notes/note-1",
	} {
		r := NewRegistry()
		m, _ := Mint()
		if err := r.Register(Canary{Marker: m, OwnerLabel: "alice", ObjectID: "42",
			SourceEndpoint: endpoint}); err != nil {
			t.Errorf("benign endpoint %s refused: %v", endpoint, err)
		}
	}
}
