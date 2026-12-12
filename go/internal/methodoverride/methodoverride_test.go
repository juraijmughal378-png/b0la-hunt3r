package methodoverride

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestMutatingTunnelViaQuery(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders/42?_method=DELETE"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/orders/42",
			RequestBody: "_method=patch&note=x"},
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL:         "https://api.example.test/orders/43",
			RequestBody: `{"_method":"PUT","note":"y"}`},
	})
	by := verdicts(entries)
	e, ok := by[VerdictMutatingTunnel]
	if !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// GET and POST group separately.
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHeaderOnSafeIsLoudOnPostQuiet(t *testing.T) {
	hdr := []models.HeaderRecord{{Name: "x-http-method-override", Present: true}}
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders/42", RequestHeaders: hdr},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/orders/42", RequestHeaders: hdr},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictHeaderOnSafe]; !ok || !e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictHeaderOnPost]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestSafeTunnelAndRefused(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://api.example.test/search?_method=GET"},
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL: "https://api.example.test/orders/42?_method=DELETE"},
		{IdentityLabel: "bob", Method: "GET", Status: 405,
			URL:            "https://api.example.test/orders/42",
			RequestHeaders: []models.HeaderRecord{{Name: "x-method-override", Present: true}}},
	})
	by := verdicts(entries)
	if e, ok := by[VerdictSafeTunnel]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictRefused]; !ok || e.Loud || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestBenignTrafficNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "DELETE", Status: 200,
			URL: "https://api.example.test/orders/42"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?method=DELETE"},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/orders",
			RequestBody: `{"note":"the _method field is documented"}`},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders?_method=BANANA"},
	})
	if len(entries) != 0 {
		t.Fatalf("benign traffic flagged: %+v", entries)
	}
}

func TestEmptyAndMalformed(t *testing.T) {
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil = %+v", got)
	}
	got := Analyze([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200, URL: "://bad?_method=DELETE"},
	})
	for _, e := range got {
		if e.Template == "" {
			t.Fatalf("empty template: %+v", e)
		}
	}
}
