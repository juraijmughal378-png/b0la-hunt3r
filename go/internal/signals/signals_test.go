package signals

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  body,
	}
}

func TestCollectRollsUpLoudFirst(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users", 200, `[]`),
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1,"email":"a@x"}`),
		ex("bob", "GET", "http://lab/api/profile", 200, `{"id":2}`),
	}, nil)
	if len(signals) != 2 {
		t.Fatalf("signals = %+v", signals)
	}
	if !signals[0].Loud || signals[0].Module != "adminpath" {
		t.Fatalf("first signal = %+v", signals[0])
	}
	if signals[1].Loud || signals[1].Module != "fieldvis" {
		t.Fatalf("second signal = %+v", signals[1])
	}
}

func TestCollectQuietVerdictsOmitted(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200, `{"id":9,"title":"a"}`),
		ex("bob", "GET", "http://lab/api/documents/10", 200, `{"id":10,"title":"b"}`),
		ex("alice", "GET", "http://lab/api/missing", 404, `{"error":"not found"}`),
	}, nil)
	if len(signals) != 0 {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestCollectWithoutSpecSkipsShadowBulk(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/undocumented", 200, `{"id":1}`),
	}, nil)
	for _, s := range signals {
		if s.Module == "shadow" || s.Module == "bulk" {
			t.Fatalf("spec-side signal without spec: %+v", s)
		}
	}
}

func TestCollectWithSpecIncludesShadow(t *testing.T) {
	spec := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/api/documents": map[string]any{
				"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}},
			},
		},
	}
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/undocumented", 200, `{"id":1}`),
	}, spec)
	found := false
	for _, s := range signals {
		if s.Module == "shadow" && s.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestSummaryCounts(t *testing.T) {
	signals := []Signal{{Loud: true}, {Loud: false}, {Loud: true}}
	if got := Summary(signals); !strings.Contains(got, "3 signal(s), 2 loud") {
		t.Fatalf("summary = %q", got)
	}
}

func TestEmptyInput(t *testing.T) {
	if signals := Collect(nil, nil); len(signals) != 0 {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestCollectIncludesGraphqlLoud(t *testing.T) {
	req := `{"query":"query($id: ID!) { user(id: $id) { id } }","variables":{"id":"42"}}`
	resp := `{"data":{"user":{"id":"42"}}}`
	mk := func(identity string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: "POST",
			URL: "http://127.0.0.1:4000/graphql", Status: 200,
			RequestBody: req, ResponseBody: resp}
	}
	signals := Collect([]models.Exchange{mk("alice"), mk("bob")}, nil)
	found := false
	for _, s := range signals {
		if s.Module == "graphql" && s.Verdict == "cross_id_served" && s.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("graphql cross_id_served loud signal missing: %+v", signals)
	}
}
