package dvgaprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// fakeDVGA is a DVGA-shaped paste API. In vulnerable
// mode resolvers never check ownership (the DVGA
// pattern); in defended mode private pastes are
// owner-scoped. Identity comes from X-Lab-User.
type fakeDVGA struct {
	mu       sync.Mutex
	defended bool
	// defendAnon: anonymous refused while authenticated
	// cross-account access stays vulnerable (pure BOLA).
	defendAnon bool
	// defendAuthNonOwner: authenticated non-owner
	// refused while anonymous stays vulnerable
	// (unauthenticated disclosure only).
	defendAuthNonOwner bool
	// anonStatus, when non-zero, is answered to every
	// anonymous request (unjudgeable anonymous leg).
	anonStatus int
	nextID     int
	pastes     map[int]*fakePaste
}

type fakePaste struct {
	id      int
	owner   string
	title   string
	content string
	public  bool
}

var idRe = regexp.MustCompile(`id:\s*(\d+)`)
var contentRe = regexp.MustCompile(`content:\s*"([^"]*)"`)

func (f *fakeDVGA) handler(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-Lab-User")
	if user == "" && f.anonStatus != 0 {
		w.WriteHeader(f.anonStatus)
		fmt.Fprint(w, `{"errors":[{"message":"anon boom"}]}`)
		return
	}
	var env struct {
		Query string `json:"query"`
	}
	_ = json.NewDecoder(r.Body).Decode(&env)
	q := env.Query
	f.mu.Lock()
	defer f.mu.Unlock()
	write := func(v any) {
		raw, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}
	pasteJSON := func(p *fakePaste) map[string]any {
		return map[string]any{"id": p.id, "title": p.title,
			"content": p.content, "public": p.public}
	}
	visible := func(p *fakePaste) bool {
		if p.public || p.owner == user {
			return true
		}
		if f.defended {
			return false
		}
		if user == "" {
			return !f.defendAnon
		}
		return !f.defendAuthNonOwner
	}
	switch {
	case strings.Contains(q, "__schema"):
		write(map[string]any{"data": map[string]any{"__schema": map[string]any{
			"queryType":    map[string]any{"fields": []map[string]string{{"name": "paste"}, {"name": "pastes"}}},
			"mutationType": map[string]any{"fields": []map[string]string{{"name": "createPaste"}, {"name": "editPaste"}, {"name": "deletePaste"}}},
		}}})
	case strings.Contains(q, "createPaste"):
		f.nextID++
		p := &fakePaste{id: f.nextID, owner: user, title: "b0la-probe",
			content: contentRe.FindStringSubmatch(q)[1], public: false}
		f.pastes[p.id] = p
		write(map[string]any{"data": map[string]any{"createPaste": pasteJSON(p)}})
	case strings.Contains(q, "editPaste"):
		id, _ := strconv.Atoi(idRe.FindStringSubmatch(q)[1])
		p := f.pastes[id]
		if p != nil && visible(p) {
			p.content = contentRe.FindStringSubmatch(q)[1]
			write(map[string]any{"data": map[string]any{"editPaste": pasteJSON(p)}})
		} else {
			write(map[string]any{"data": map[string]any{"editPaste": nil}})
		}
	case strings.Contains(q, "deletePaste"):
		id, _ := strconv.Atoi(idRe.FindStringSubmatch(q)[1])
		p := f.pastes[id]
		if p != nil && visible(p) {
			delete(f.pastes, id)
			write(map[string]any{"data": map[string]any{"deletePaste": pasteJSON(p)}})
		} else {
			write(map[string]any{"data": map[string]any{"deletePaste": nil}})
		}
	case strings.Contains(q, "pastes"):
		wantPublic := !strings.Contains(q, "public: false")
		// DVGA default: public defaults false, so a bare
		// pastes{} lists private pastes in vulnerable mode.
		if !strings.Contains(q, "public:") {
			wantPublic = false
		}
		var out []map[string]any
		for _, p := range f.pastes {
			if p.public == wantPublic && visible(p) {
				out = append(out, pasteJSON(p))
			}
		}
		if out == nil {
			out = []map[string]any{}
		}
		write(map[string]any{"data": map[string]any{"pastes": out}})
	case strings.Contains(q, "paste("):
		id, _ := strconv.Atoi(idRe.FindStringSubmatch(q)[1])
		p := f.pastes[id]
		if p != nil && visible(p) {
			write(map[string]any{"data": map[string]any{"paste": pasteJSON(p)}})
		} else {
			write(map[string]any{"data": map[string]any{"paste": nil}})
		}
	default:
		w.WriteHeader(400)
		fmt.Fprint(w, `{"errors":[{"message":"unknown"}]}`)
	}
}

func runProbe(t *testing.T, defended bool) []Result {
	t.Helper()
	fake := &fakeDVGA{defended: defended, pastes: map[int]*fakePaste{}}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	results, err := Run(context.Background(), Config{
		Endpoint: srv.URL + "/graphql",
		Owner:    Identity{Label: "alice", Headers: map[string]string{"X-Lab-User": "alice"}},
		As:       Identity{Label: "bob", Headers: map[string]string{"X-Lab-User": "bob"}},
		Marker:   "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return results
}

func TestProbeVulnerable(t *testing.T) {
	results := runProbe(t, false)
	if len(results) != 5 {
		t.Fatalf("want 5 paths, got %+v", results)
	}
	for _, r := range results {
		if r.Verdict != oracle.Confirmed || !r.Reportable {
			t.Errorf("%s: want CONFIRMED reportable, got %+v", r.Path, r)
		}
	}
}

func TestProbeDefended(t *testing.T) {
	for _, r := range runProbe(t, true) {
		if r.Verdict != oracle.NotConfirmed || r.Reportable || r.Class != "" {
			t.Errorf("%s: want NOT_CONFIRMED, got %+v", r.Path, r)
		}
	}
}

func TestProbeRefusals(t *testing.T) {
	base := Config{
		Owner:  Identity{Label: "alice", Headers: map[string]string{"X-Lab-User": "alice"}},
		As:     Identity{Label: "bob", Headers: map[string]string{"X-Lab-User": "bob"}},
		Marker: "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef",
	}
	base.Endpoint = "http://203.0.113.10:5013/graphql"
	if _, err := Run(context.Background(), base); err == nil ||
		!strings.Contains(err.Error(), "loopback") {
		t.Errorf("non-loopback should refuse, got %v", err)
	}
	base.Endpoint = "http://127.0.0.1:5013/graphql"
	base.Marker = "not-a-marker"
	if _, err := Run(context.Background(), base); err == nil {
		t.Error("bad marker should refuse")
	}
}

func TestProbeSameAuthRefuses(t *testing.T) {
	_, err := Run(context.Background(), Config{
		Endpoint: "http://127.0.0.1:5013/graphql",
		Owner:    Identity{Label: "alice", Headers: map[string]string{"Authorization": "Bearer same"}},
		As:       Identity{Label: "bob", Headers: map[string]string{"Authorization": "Bearer same"}},
		Marker:   "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef",
	})
	if err == nil || !strings.Contains(err.Error(), "distinct") {
		t.Errorf("identical auth material should refuse, got %v", err)
	}
	_, err = Run(context.Background(), Config{
		Endpoint: "http://user:" + "pass" + "@127.0.0.1:5013/graphql",
		Owner:    Identity{Label: "alice", Headers: map[string]string{"X-Lab-User": "alice"}},
		As:       Identity{Label: "bob", Headers: map[string]string{"X-Lab-User": "bob"}},
		Marker:   "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef",
	})
	if err == nil || !strings.Contains(err.Error(), "userinfo") {
		t.Errorf("userinfo endpoint should refuse, got %v", err)
	}
}
