// Package gqllab is a controlled, loopback-only GraphQL
// lab plus a live proof runner (2026-12-19).
//
// Why it exists: the Phase 1 gaps were "live GraphQL
// proof" and "live delete confirmation". crAPI/Juice Shop
// defended the delete attempts and expose no suitable
// GraphQL object surface, so those proofs could not be
// honestly claimed from the existing labs. This package
// closes the *engine* half of the gap: a self-built
// GraphQL service with per-resolver ownership checks that
// can be switched vulnerable / defended / partial-fix,
// against which the real replay engine, oracle and
// stateverify run end to end over HTTP — direct field,
// node(id:) global-ID refetch, nested viewer.documents,
// and a deleteDocument mutation.
//
// Honesty contract: results from this lab prove the
// engine judges GraphQL shapes correctly. They are NOT
// evidence about crAPI, Juice Shop, or any third-party
// product, and every report surface must label them
// "controlled local lab".
package gqllab

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/stateverify"
)

// Mode selects which resolvers enforce ownership.
type Mode string

const (
	// Vulnerable: no resolver checks ownership (the
	// classic bolted-on-at-HTTP-layer failure).
	Vulnerable Mode = "vulnerable"
	// Defended: every resolver checks ownership;
	// cross-owner reads return data:null + FORBIDDEN,
	// cross-owner delete is refused and state is intact.
	Defended Mode = "defended"
	// Partial: direct document field fixed, node(id:)
	// and delete mutation forgotten — the partial-fix
	// shape gql-paths warns about.
	Partial Mode = "partial"
)

// ValidMode reports whether m is a known mode.
func ValidMode(m Mode) bool {
	return m == Vulnerable || m == Defended || m == Partial
}

// Lab identities. These are throwaway loopback fixture
// tokens, not credentials for anything real.
const (
	aliceToken = "lab-alice-token"
	bobToken   = "lab-bob-token"
)

type document struct {
	ID     string
	Owner  string
	Title  string
	Body   string // carries the owner's canary marker
	Shared bool
}

// Server is the in-memory GraphQL lab. Safe for
// concurrent use.
type Server struct {
	Mode Mode

	mu   sync.Mutex
	docs map[string]*document
	// AliceMarker/BobMarker are the planted canaries.
	// Callers must never print them raw; use hashes.
	AliceMarker string
	BobMarker   string
	// Requests counts GraphQL operations served, per
	// root field, for audit assertions in tests.
	Requests map[string]int
}

// New builds a lab in the given mode with fresh canaries.
func New(mode Mode) (*Server, error) {
	if !ValidMode(mode) {
		return nil, fmt.Errorf("gqllab: unknown mode %q", mode)
	}
	am, err := canary.Mint()
	if err != nil {
		return nil, err
	}
	bm, err := canary.Mint()
	if err != nil {
		return nil, err
	}
	s := &Server{Mode: mode, AliceMarker: am, BobMarker: bm,
		docs: map[string]*document{}, Requests: map[string]int{}}
	s.plantLocked()
	return s, nil
}

func (s *Server) plantLocked() {
	s.docs = map[string]*document{
		"1": {ID: "1", Owner: "alice", Title: "alice private note", Body: s.AliceMarker},
		"2": {ID: "2", Owner: "bob", Title: "bob private note", Body: s.BobMarker},
		"3": {ID: "3", Owner: "alice", Title: "shared roadmap", Body: "shared with the whole team", Shared: true},
	}
}

// Replant restores the seed documents (used between the
// two clean delete runs so run two is independent).
func (s *Server) Replant() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.plantLocked()
}

// GlobalID renders the Relay-style opaque ID. It is just
// base64("Document:<id>") — encoding, not authorisation.
func GlobalID(id string) string {
	return base64.StdEncoding.EncodeToString([]byte("Document:" + id))
}

func decodeGlobalID(gid string) (string, bool) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(gid))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(gid))
		if err != nil {
			return "", false
		}
	}
	parts := strings.SplitN(string(raw), ":", 2)
	if len(parts) != 2 || parts[0] != "Document" || parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func identityOf(r *http.Request) string {
	switch strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
	case aliceToken:
		return "alice"
	case bobToken:
		return "bob"
	}
	return ""
}

// enforces reports whether the named resolver checks
// ownership in this mode.
func (s *Server) enforces(resolver string) bool {
	switch s.Mode {
	case Defended:
		return true
	case Partial:
		return resolver == "document" || resolver == "viewer"
	default:
		return false
	}
}

type gqlRequest struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func docJSON(d *document) map[string]any {
	return map[string]any{"id": GlobalID(d.ID), "title": d.Title, "body": d.Body, "owner": d.Owner}
}

// Handler serves POST /graphql only.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" || r.Method != http.MethodPost {
			writeJSON(w, http.StatusNotFound, map[string]any{"errors": []any{map[string]any{"message": "not found"}}})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "bad body"}}})
			return
		}
		var req gqlRequest
		if json.Unmarshal(body, &req) != nil || strings.TrimSpace(req.Query) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"errors": []any{map[string]any{"message": "bad graphql envelope"}}})
			return
		}
		who := identityOf(r)
		if who == "" {
			// GraphQL-over-HTTP commonly still answers 200
			// with errors; unauthenticated must never see
			// the marker in any mode.
			writeJSON(w, http.StatusOK, map[string]any{
				"data":   nil,
				"errors": []any{map[string]any{"message": "UNAUTHENTICATED", "extensions": map[string]any{"code": "UNAUTHENTICATED"}}},
			})
			return
		}
		idVar, _ := req.Variables["id"].(string)
		q := rootFieldOf(req.Query)
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case q == "deleteDocument":
			s.Requests["deleteDocument"]++
			s.serveDelete(w, who, idVar)
		case q == "node":
			s.Requests["node"]++
			id, ok := decodeGlobalID(idVar)
			if !ok {
				id = idVar
			}
			s.serveRead(w, who, "node", id)
		case q == "viewer":
			s.Requests["viewer"]++
			var mine []any
			ids := make([]string, 0, len(s.docs))
			for id := range s.docs {
				ids = append(ids, id)
			}
			sort.Strings(ids)
			for _, id := range ids {
				d := s.docs[id]
				// Nested path: in vulnerable mode the
				// viewer resolver leaks every document;
				// defended/partial scope to the viewer
				// plus shared.
				if !s.enforces("viewer") || d.Owner == who || d.Shared {
					mine = append(mine, docJSON(d))
				}
			}
			if mine == nil {
				mine = []any{}
			}
			writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"viewer": map[string]any{"documents": mine}}})
		case q == "document":
			s.Requests["document"]++
			id, ok := decodeGlobalID(idVar)
			if !ok {
				id = idVar
			}
			s.serveRead(w, who, "document", id)
		default:
			writeJSON(w, http.StatusOK, map[string]any{"data": nil,
				"errors": []any{map[string]any{"message": "unknown field"}}})
		}
	})
}

func (s *Server) serveRead(w http.ResponseWriter, who, resolver, id string) {
	d, ok := s.docs[id]
	field := resolver
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{field: nil}})
		return
	}
	if s.enforces(resolver) && d.Owner != who && !d.Shared {
		// Soft-200 enforcement: HTTP 200, data null,
		// FORBIDDEN error. Similarity tools flag this
		// shape; the oracle must not.
		writeJSON(w, http.StatusOK, map[string]any{
			"data":   map[string]any{field: nil},
			"errors": []any{map[string]any{"message": "FORBIDDEN", "extensions": map[string]any{"code": "FORBIDDEN"}}},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{field: docJSON(d)}})
}

func (s *Server) serveDelete(w http.ResponseWriter, who, idVar string) {
	id, ok := decodeGlobalID(idVar)
	if !ok {
		id = idVar
	}
	d, exists := s.docs[id]
	if !exists {
		writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleteDocument": nil}})
		return
	}
	if s.enforces("deleteDocument") && d.Owner != who {
		writeJSON(w, http.StatusOK, map[string]any{
			"data":   map[string]any{"deleteDocument": nil},
			"errors": []any{map[string]any{"message": "FORBIDDEN", "extensions": map[string]any{"code": "FORBIDDEN"}}},
		})
		return
	}
	delete(s.docs, id)
	writeJSON(w, http.StatusOK, map[string]any{"data": map[string]any{"deleteDocument": map[string]any{"id": GlobalID(id), "deleted": true}}})
}

// ---- live proof runner ----

// PathResult is one judged path. MarkerHash only; the
// raw marker never appears in a result.
type PathResult struct {
	Path       string          `json:"path"`
	Decision   oracle.Decision `json:"decision"`
	DurationMS int64           `json:"duration_ms"`
}

// Report is the full lab run.
type Report struct {
	Mode       Mode         `json:"mode"`
	Paths      []PathResult `json:"paths"` // read paths, ConfirmTwice-applied
	Delete     PathResult   `json:"delete"`
	DeleteRuns int          `json:"delete_runs"`
	CleanupOK  bool         `json:"cleanup_verified"`
	ElapsedMS  int64        `json:"elapsed_ms"`
	Note       string       `json:"note"`
}

func exchange(url, query string, vars map[string]any) models.Exchange {
	env, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	return models.Exchange{IdentityLabel: "alice", Method: "POST", URL: url, RequestBody: string(env)}
}

const (
	qDocument = `query($id: ID!) { document(id: $id) { id title body owner } }`
	qNode     = `query($id: ID!) { node(id: $id) { id title body owner } }`
	qViewer   = `query { viewer { documents { id title body owner } } }`
	mDelete   = `mutation($id: ID!) { deleteDocument(id: $id) { id deleted } }`
)

// RunProofs executes the proof suite against a lab base
// URL (loopback only — enforced via scope). Read paths
// are judged twice (ConfirmTwice); the delete path runs
// stateverify twice with a replant between runs.
func RunProofs(ctx context.Context, base string, srv *Server) (Report, error) {
	start := time.Now()
	if srv == nil {
		return Report{}, fmt.Errorf("gqllab: server is required")
	}
	// Fresh seed state: a lab touched beforehand (or a
	// previous run that errored mid-delete) must not
	// judge read paths against a missing document and
	// report a false "defended".
	srv.Replant()
	url := strings.TrimSuffix(base, "/") + "/graphql"
	sc := scope.NewScope("127.0.0.1", "localhost")
	if _, err := sc.Check(url); err != nil {
		return Report{}, fmt.Errorf("gqllab: lab URL out of loopback scope: %w", err)
	}
	engine := replay.NewEngine(replay.Options{Scope: sc, AllowStateChanging: true, MinInterval: -1})
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "Bearer " + aliceToken}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "Bearer " + bobToken}}
	anon := models.Identity{Label: "anonymous"}

	reg := canary.NewRegistry()
	if err := reg.Register(canary.Canary{Marker: srv.AliceMarker, OwnerLabel: "alice", ObjectID: "1", SourceEndpoint: url}); err != nil {
		return Report{}, err
	}
	if err := reg.Register(canary.Canary{Marker: srv.BobMarker, OwnerLabel: "bob", ObjectID: "2", SourceEndpoint: url}); err != nil {
		return Report{}, err
	}

	// Bob baseline: his own viewer listing. In defended
	// mode it must not contain alice's marker; in
	// vulnerable mode the nested leak puts it there,
	// which the oracle would (correctly) call shared
	// baseline for other paths — so baseline is taken
	// from bob's own document read instead, the traffic
	// bob legitimately owns in every mode.
	bobOwn, err := engine.Replay(ctx, exchange(url, qDocument, map[string]any{"id": GlobalID("2")}), bob)
	if err != nil {
		return Report{}, err
	}
	unauth, err := engine.Replay(ctx, exchange(url, qNode, map[string]any{"id": GlobalID("1")}), anon)
	if err != nil {
		return Report{}, err
	}

	rep := Report{Mode: srv.Mode, Note: "controlled local GraphQL lab (self-built); proves engine judging, not any third-party product"}
	reads := []struct {
		name, query string
		vars        map[string]any
	}{
		{"document", qDocument, map[string]any{"id": GlobalID("1")}},
		{"node", qNode, map[string]any{"id": GlobalID("1")}},
		{"viewer.documents", qViewer, nil},
	}
	for _, rd := range reads {
		t0 := time.Now()
		var decisions []oracle.Decision
		for run := 0; run < 2; run++ {
			res, err := engine.Replay(ctx, exchange(url, rd.query, rd.vars), bob)
			if err != nil {
				return Report{}, err
			}
			decisions = append(decisions, oracle.Judge(oracle.Input{
				OwnerLabel: "alice", AccessedAs: "bob", Replay: res,
				Registry: reg, BaselineBodies: []string{bobOwn.Exchange.ResponseBody},
				UnauthenticatedBody: unauth.Exchange.ResponseBody,
				OwnerStatus:         200, ObjectID: GlobalID("1"),
			}))
		}
		rep.Paths = append(rep.Paths, PathResult{
			Path: rd.name, Decision: oracle.ConfirmTwice(decisions[0], decisions[1]),
			DurationMS: time.Since(t0).Milliseconds(),
		})
	}

	// Delete: two independent stateverify runs, replant
	// between them. Snapshot read is a GraphQL query
	// over POST — the shape stateverify must accept.
	t0 := time.Now()
	var delDecisions []oracle.Decision
	cleanup := true
	for run := 0; run < 2; run++ {
		srv.Replant()
		res, err := stateverify.Run(ctx, stateverify.Input{
			Engine: engine, Owner: alice, As: bob, Marker: srv.AliceMarker,
			Read:  exchange(url, qNode, map[string]any{"id": GlobalID("1")}),
			Write: exchange(url, mDelete, map[string]any{"id": GlobalID("1")}),
		})
		if err != nil {
			return Report{}, fmt.Errorf("gqllab: delete run %d: %w", run+1, err)
		}
		delDecisions = append(delDecisions, res.Decision)
		cleanup = cleanup && res.CleanupVerified
	}
	rep.Delete = PathResult{Path: "deleteDocument",
		Decision:   oracle.ConfirmTwice(delDecisions[0], delDecisions[1]),
		DurationMS: time.Since(t0).Milliseconds()}
	rep.DeleteRuns = 2
	rep.CleanupOK = cleanup
	srv.Replant()
	rep.ElapsedMS = time.Since(start).Milliseconds()
	return rep, nil
}

// rootFieldOf returns the first root field of the
// operation, ignoring comments and string literals —
// routing by substring let a "# node" comment flip a
// document query onto the node resolver, and a comment
// mentioning deleteDocument execute the delete.
func rootFieldOf(query string) string {
	doc := stripLiterals(query)
	depth := 0
	for i := 0; i < len(doc); i++ {
		switch {
		case doc[i] == '{':
			depth++
		case doc[i] == '}':
			depth--
		case depth == 1 && isNameStart(doc[i]):
			j := i
			for j < len(doc) && isNameChar(doc[j]) {
				j++
			}
			return doc[i:j]
		}
	}
	return ""
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isNameChar(c byte) bool { return isNameStart(c) || (c >= '0' && c <= '9') }

// stripLiterals blanks comments (LF or CR terminated)
// and string literals, preserving length/newlines.
func stripLiterals(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] == '#':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				b[i] = ' '
				i++
			}
			i--
		case b[i] == '"':
			j := i + 1
			for j < len(b) && b[j] != '"' && b[j] != '\n' {
				if b[j] == '\\' {
					j++
				}
				j++
			}
			end := j + 1
			if end > len(b) {
				end = len(b)
			}
			for k := i; k < end; k++ {
				if b[k] != '\n' {
					b[k] = ' '
				}
			}
			i = end - 1
		}
	}
	return string(b)
}
