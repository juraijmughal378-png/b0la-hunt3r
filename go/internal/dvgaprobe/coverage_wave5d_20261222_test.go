package dvgaprobe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Wave5D (2026-12-22 evening): error/unattributed branches
// of the DVGA probe judges. A confirmation must never be
// manufactured from a systematic status, a GraphQL errors
// array, or a missing control paste.

type wave5dDVGA struct {
	mu        sync.Mutex
	next      int
	content   map[int]string
	editApply bool
	editErr   bool
	editCode  int
	delApply  bool
	delErr    bool
	delCode   int
	delAll    bool // delete also removes the control paste
	readCode  map[string]int
}

func (f *wave5dDVGA) handler(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-Lab-User")
	var env struct {
		Query string `json:"query"`
	}
	_ = json.NewDecoder(r.Body).Decode(&env)
	q := env.Query
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.content == nil {
		f.content = map[int]string{}
	}
	write := func(code int, v any) {
		raw, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(raw)
	}
	paste := func(id int) map[string]any {
		return map[string]any{"id": id, "title": "b0la-probe",
			"content": f.content[id], "public": false}
	}
	idOf := func() int {
		m := idRe.FindStringSubmatch(q)
		id, _ := strconv.Atoi(m[1])
		return id
	}
	switch {
	case strings.Contains(q, "__schema"):
		write(200, map[string]any{"data": map[string]any{"__schema": map[string]any{
			"queryType":    map[string]any{"fields": []map[string]string{{"name": "paste"}, {"name": "pastes"}}},
			"mutationType": map[string]any{"fields": []map[string]string{{"name": "createPaste"}, {"name": "editPaste"}, {"name": "deletePaste"}}},
		}}})
	case strings.Contains(q, "createPaste"):
		f.next++
		f.content[f.next] = contentRe.FindStringSubmatch(q)[1]
		write(200, map[string]any{"data": map[string]any{"createPaste": paste(f.next)}})
	case strings.Contains(q, "editPaste"):
		id := idOf()
		if f.editApply {
			f.content[id] = contentRe.FindStringSubmatch(q)[1]
		}
		code := f.editCode
		if code == 0 {
			code = 200
		}
		if f.editErr {
			write(code, map[string]any{"data": map[string]any{"editPaste": nil},
				"errors": []map[string]string{{"message": "edit refused"}}})
		} else {
			write(code, map[string]any{"data": map[string]any{"editPaste": paste(id)}})
		}
	case strings.Contains(q, "deletePaste"):
		id := idOf()
		obj := paste(id)
		if f.delApply {
			delete(f.content, id)
		}
		if f.delAll {
			f.content = map[int]string{}
		}
		code := f.delCode
		if code == 0 {
			code = 200
		}
		if f.delErr {
			write(code, map[string]any{"data": map[string]any{"deletePaste": nil},
				"errors": []map[string]string{{"message": "delete refused"}}})
		} else {
			write(code, map[string]any{"data": map[string]any{"deletePaste": obj}})
		}
	case strings.Contains(q, "paste("):
		if code := f.readCode[user]; code != 0 {
			write(code, map[string]any{"errors": []map[string]string{{"message": "boom"}}})
			return
		}
		id := idOf()
		if _, ok := f.content[id]; ok {
			write(200, map[string]any{"data": map[string]any{"paste": paste(id)}})
		} else {
			write(200, map[string]any{"data": map[string]any{"paste": nil}})
		}
	default:
		write(200, map[string]any{"data": map[string]any{"pastes": []any{}}})
	}
}

func wave5dProbe(t *testing.T, h http.HandlerFunc) *probe {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &probe{
		cfg: Config{
			Endpoint: srv.URL,
			Owner:    Identity{Label: "alice", Headers: map[string]string{"X-Lab-User": "alice"}},
			As:       Identity{Label: "bob", Headers: map[string]string{"X-Lab-User": "bob"}},
		},
		client: srv.Client(),
	}
}

func TestWave5DGQLTransportEdges(t *testing.T) {
	ctx := context.Background()
	// Oversized body: refuse to judge a truncated body.
	p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", maxBody+1))
	})
	if _, _, err := p.gql(ctx, p.cfg.Owner, "{ me }"); err == nil ||
		!strings.Contains(err.Error(), "refusing to judge") {
		t.Errorf("oversized body err = %v", err)
	}
	// Identity headers and content type are forwarded.
	var gotUser, gotCT string
	p = wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotCT = r.Header.Get("X-Lab-User"), r.Header.Get("Content-Type")
		fmt.Fprint(w, `{"data":{}}`)
	})
	status, body, err := p.gql(ctx, p.cfg.As, "{ me }")
	if err != nil || status != 200 || body != `{"data":{}}` {
		t.Fatalf("gql = %d %q %v", status, body, err)
	}
	if gotUser != "bob" || gotCT != "application/json" {
		t.Errorf("forwarded user=%q ct=%q", gotUser, gotCT)
	}
	// Malformed endpoint fails at request construction.
	p.cfg.Endpoint = "://not-a-url"
	if _, _, err := p.gql(ctx, p.cfg.Owner, "{ me }"); err == nil {
		t.Error("malformed endpoint must error")
	}
	// Dead server is a transport error, not a verdict.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	p.cfg.Endpoint = deadURL
	p.client = &http.Client{Transport: &http.Transport{Proxy: nil}}
	if _, _, err := p.gql(ctx, p.cfg.Owner, "{ me }"); err == nil {
		t.Error("dead endpoint must error")
	}
}

func TestWave5DCheckSchemaRefusals(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		body string
		code int
		want string
	}{
		{"status", `{}`, 500, "introspection status 500"},
		{"non-json", `not json`, 200, "not the expected JSON shape"},
		{"missing query field", `{"data":{"__schema":{"queryType":{"fields":[{"name":"pastes"}]},"mutationType":{"fields":[{"name":"createPaste"},{"name":"editPaste"},{"name":"deletePaste"}]}}}}`,
			200, `query type lacks "paste"`},
		{"missing mutation field", `{"data":{"__schema":{"queryType":{"fields":[{"name":"paste"},{"name":"pastes"}]},"mutationType":{"fields":[{"name":"createPaste"},{"name":"editPaste"}]}}}}`,
			200, `mutation type lacks "deletePaste"`},
	}
	for _, tc := range cases {
		p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
			fmt.Fprint(w, tc.body)
		})
		if err := p.checkSchema(ctx); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: checkSchema err = %v, want %q", tc.name, err, tc.want)
		}
	}
	fake := &wave5dDVGA{}
	p := wave5dProbe(t, fake.handler)
	if err := p.checkSchema(ctx); err != nil {
		t.Errorf("full schema must pass: %v", err)
	}
}

func TestWave5DPlantRefusals(t *testing.T) {
	ctx := context.Background()
	// Plant answered 500.
	p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	if _, err := p.plant(ctx); err == nil || !strings.Contains(err.Error(), "plant status 500") {
		t.Errorf("plant 500 err = %v", err)
	}
	// Plant returns errors / no id.
	p = wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":{"createPaste":null},"errors":[{"message":"no"}]}`)
	})
	if _, err := p.plant(ctx); err == nil || !strings.Contains(err.Error(), "no valid paste id") {
		t.Errorf("plant no-id err = %v", err)
	}
	// Read-back shows the paste public: refuse to judge
	// reads against a public canary.
	p = wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Query string `json:"query"`
		}
		_ = json.NewDecoder(r.Body).Decode(&env)
		if strings.Contains(env.Query, "createPaste") {
			fmt.Fprint(w, `{"data":{"createPaste":{"id":1,"content":"x","public":false}}}`)
		} else {
			fmt.Fprint(w, `{"data":{"paste":{"id":1,"content":"x","public":true}}}`)
		}
	})
	if _, err := p.plant(ctx); err == nil || !strings.Contains(err.Error(), "not verified private") {
		t.Errorf("plant public read-back err = %v", err)
	}
	// Healthy plant registers for cleanup and verifies.
	fake := &wave5dDVGA{delApply: true}
	p = wave5dProbe(t, fake.handler)
	planted, err := p.plant(ctx)
	if err != nil || planted.id != 1 || planted.marker == "" || len(p.planted) != 1 {
		t.Fatalf("plant = %+v err=%v planted=%d", planted, err, len(p.planted))
	}
	if !p.cleanup(ctx) {
		t.Error("cleanup of planted paste must verify")
	}
	// Cleanup reports false when the paste survives
	// (delete is a no-op in this fake configuration).
	fake2 := &wave5dDVGA{delApply: false}
	p = wave5dProbe(t, fake2.handler)
	if _, err := p.plant(ctx); err != nil {
		t.Fatal(err)
	}
	if p.cleanup(ctx) {
		t.Error("cleanup must fail when the paste remains readable")
	}
}

func TestWave5DJudgeLegsUnattributedAndSystematic(t *testing.T) {
	ctx := context.Background()
	readQuery := func(id int) string {
		return fmt.Sprintf(`{ paste(id: %d) { id title content public } }`, id)
	}
	// Attacker read throttled: authorization never judged.
	fake := &wave5dDVGA{readCode: map[string]int{"bob": 429}}
	p := wave5dProbe(t, fake.handler)
	verdict, reason := p.judgeReadLeg(ctx, p.cfg.As, readQuery)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "429") {
		t.Errorf("throttled read leg = %v %q", verdict, reason)
	}
	// Edit landed but was not cleanly accepted (errors
	// array): unattributed, never confirmed.
	fake = &wave5dDVGA{editApply: true, editErr: true}
	p = wave5dProbe(t, fake.handler)
	verdict, reason = p.judgeEditLeg(ctx, p.cfg.As)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "unattributed") {
		t.Errorf("errored edit leg = %v %q", verdict, reason)
	}
	// Edit answered 500 and content unchanged: systematic.
	fake = &wave5dDVGA{editCode: 500}
	p = wave5dProbe(t, fake.handler)
	verdict, reason = p.judgeEditLeg(ctx, p.cfg.As)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "500") {
		t.Errorf("systematic edit leg = %v %q", verdict, reason)
	}
	// Clean defended edit: read-back unchanged, 200.
	fake = &wave5dDVGA{}
	p = wave5dProbe(t, fake.handler)
	verdict, _ = p.judgeEditLeg(ctx, p.cfg.As)
	if verdict != oracle.NotConfirmed {
		t.Errorf("defended edit leg = %v, want NotConfirmed", verdict)
	}
	// Paste gone but delete carried errors: unattributed.
	fake = &wave5dDVGA{delApply: true, delErr: true}
	p = wave5dProbe(t, fake.handler)
	verdict, reason = p.judgeDeleteLeg(ctx, p.cfg.As)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "unattributed") {
		t.Errorf("errored delete leg = %v %q", verdict, reason)
	}
	// Control paste also gone: delete unattributed even
	// though the target vanished cleanly.
	fake = &wave5dDVGA{delApply: true, delAll: true}
	p = wave5dProbe(t, fake.handler)
	verdict, reason = p.judgeDeleteLeg(ctx, p.cfg.As)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "control paste missing") {
		t.Errorf("control-gone delete leg = %v %q", verdict, reason)
	}
	// Delete throttled, paste intact: systematic.
	fake = &wave5dDVGA{delCode: 429}
	p = wave5dProbe(t, fake.handler)
	verdict, reason = p.judgeDeleteLeg(ctx, p.cfg.As)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "429") {
		t.Errorf("throttled delete leg = %v %q", verdict, reason)
	}
	// Plant failure inside a leg is inconclusive, and the
	// leg still runs its second reproduction attempt.
	p = wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
	verdict, reason = p.judgeReadLeg(ctx, p.cfg.As, readQuery)
	if verdict != oracle.Inconclusive || !strings.Contains(reason, "plant failed") {
		t.Errorf("plant-failed read leg = %v %q", verdict, reason)
	}
}
