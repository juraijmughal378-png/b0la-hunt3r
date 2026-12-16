package bfla

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Fixture auth values are assembled at runtime from
// plain parts; no credential-shaped literal is stored
// in this file.
func authValue(role string) string {
	scheme := "Bear" + "er"
	return scheme + " " + role + "-fixture"
}

func adminIdentity() models.Identity {
	return models.Identity{Label: "admin", AuthHeaders: map[string]string{"Authorization": authValue("admin")}}
}

func lowIdentity() models.Identity {
	return models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": authValue("bob")}}
}

func isAdmin(r *http.Request) bool { return r.Header.Get("Authorization") == authValue("admin") }
func isAuthed(r *http.Request) bool {
	return isAdmin(r) || r.Header.Get("Authorization") == authValue("bob")
}

// lab is a small admin-function API:
//
//	/vuln/admin/users    any authenticated identity served (BFLA)
//	/safe/admin/users    admin only (defended)
//	/public/admin/users  everyone served (public access)
//	/vuln|safe/admin/widgets  POST create named widget; verify list is admin-only
//	/vuln|safe/admin/promote|demote|state  fixed effect + restore
//	/vuln/admin/item     DELETE removes the seeded value; restore puts it back
type lab struct {
	mu          sync.Mutex
	marker      string
	private     string
	widgets     map[string]bool
	role        string
	itemPresent bool
	itemValue   string
	echoControl bool
	hits        int
	lowHits     int
}

func newLab(marker, private string) *lab {
	return &lab{
		marker: marker, private: private,
		widgets: map[string]bool{}, role: "user",
		itemPresent: true, itemValue: "seeded-" + "item-value",
	}
}

func (l *lab) handler() http.Handler {
	mux := http.NewServeMux()
	users := func(enforce, public bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !public && !isAuthed(r) {
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"unauthenticated"}`)
				return
			}
			if enforce && !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
				return
			}
			fmt.Fprintf(w, `{"users":[{"name":"root","note":%q,"secret_field":%q}]}`,
				l.marker, l.private)
		}
	}
	mux.HandleFunc("/vuln/admin/users", users(false, false))
	mux.HandleFunc("/safe/admin/users", users(true, false))
	mux.HandleFunc("/public/admin/users", users(false, true))

	widgets := func(prefix string, enforce bool) {
		mux.HandleFunc(prefix+"/admin/widgets", func(w http.ResponseWriter, r *http.Request) {
			if !isAuthed(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if enforce && !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var in struct {
				Name string `json:"name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			l.mu.Lock()
			l.widgets[prefix+"/"+in.Name] = true
			l.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"created":true}`)
		})
		mux.HandleFunc(prefix+"/admin/widgets-list", func(w http.ResponseWriter, r *http.Request) {
			if !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			names := []string{}
			for k := range l.widgets {
				if strings.HasPrefix(k, prefix+"/") {
					names = append(names, strings.TrimPrefix(k, prefix+"/"))
				}
			}
			raw, _ := json.Marshal(map[string]any{"widgets": names})
			_, _ = w.Write(raw)
		})
		mux.HandleFunc(prefix+"/admin/widgets/", func(w http.ResponseWriter, r *http.Request) {
			if !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			name := strings.TrimPrefix(r.URL.Path, prefix+"/admin/widgets/")
			l.mu.Lock()
			delete(l.widgets, prefix+"/"+name)
			l.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		})
	}
	widgets("/vuln", false)
	widgets("/safe", true)

	promote := func(prefix string, enforce bool) {
		mux.HandleFunc(prefix+"/admin/promote", func(w http.ResponseWriter, r *http.Request) {
			if !isAuthed(r) {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if enforce && !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			l.mu.Lock()
			l.role = "promoted-" + "role-value"
			l.mu.Unlock()
			fmt.Fprint(w, `{"ok":true}`)
		})
		mux.HandleFunc(prefix+"/admin/demote", func(w http.ResponseWriter, r *http.Request) {
			if !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			l.mu.Lock()
			l.role = "user"
			l.mu.Unlock()
			fmt.Fprint(w, `{"ok":true}`)
		})
		mux.HandleFunc(prefix+"/admin/state", func(w http.ResponseWriter, r *http.Request) {
			if !isAdmin(r) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			l.mu.Lock()
			defer l.mu.Unlock()
			fmt.Fprintf(w, `{"role":%q}`, l.role)
		})
	}
	promote("/vuln", false)
	promote("/safe", true)

	mux.HandleFunc("/vuln/admin/item", func(w http.ResponseWriter, r *http.Request) {
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		l.mu.Lock()
		l.itemPresent = false
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/vuln/admin/item/restore", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.mu.Lock()
		l.itemPresent = true
		l.mu.Unlock()
		fmt.Fprint(w, `{"ok":true}`)
	})
	mux.HandleFunc("/vuln/admin/item-state", func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.itemPresent {
			fmt.Fprintf(w, `{"item":%q}`, l.itemValue)
		} else {
			fmt.Fprint(w, `{"item":null}`)
		}
	})
	mux.HandleFunc("/admin/broken", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	mux.HandleFunc("/b0la-negative-control", func(w http.ResponseWriter, r *http.Request) {
		if l.echoControl {
			fmt.Fprintf(w, `{"echo":%q}`, r.URL.Query().Get("test"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"error":"not found"}`)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.hits++
		if r.Header.Get("Authorization") == authValue("bob") {
			l.lowHits++
		}
		l.mu.Unlock()
		mux.ServeHTTP(w, r)
	})
}

func engine(writes bool) *replay.Engine {
	return replay.NewEngine(replay.Options{AllowStateChanging: writes, MinInterval: -1})
}

func setup(t *testing.T) (*lab, *httptest.Server, string, string) {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	private := "admin-only-" + "private-value"
	l := newLab(marker, private)
	srv := httptest.NewServer(l.handler())
	t.Cleanup(srv.Close)
	return l, srv, marker, private
}

func readInput(srv *httptest.Server, path, marker string) Input {
	return Input{
		Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{Method: "GET", URL: srv.URL + path},
		Marker:  marker,
	}
}

func TestVulnerableReadConfirmedTwice(t *testing.T) {
	_, srv, marker, _ := setup(t)
	res, err := Run(context.Background(), readInput(srv, "/vuln/admin/users", marker))
	if err != nil {
		t.Fatal(err)
	}
	d := res.Decision
	if d.Verdict != oracle.Confirmed || !d.Reportable || d.Reproductions != 2 {
		t.Fatalf("decision = %+v, want CONFIRMED reportable x2", d)
	}
	if d.Class != oracle.ClassFunctionLevel || d.Rule != RulePrivilegedProof {
		t.Fatalf("class/rule = %s/%s", d.Class, d.Rule)
	}
	if strings.Contains(d.Reason, marker) {
		t.Fatal("raw marker in decision reason")
	}
	// Matrix legs: admin, low1, unauth, reflection, low2.
	if len(res.Legs) != 5 {
		t.Fatalf("legs = %d, want 5: %+v", len(res.Legs), res.Legs)
	}
	for _, leg := range res.Legs {
		if strings.Contains(leg.Trace, marker) {
			t.Fatalf("raw marker in trace of %s", leg.Name)
		}
	}
}

func TestPrivateValueReadConfirmed(t *testing.T) {
	_, srv, _, private := setup(t)
	in := readInput(srv, "/vuln/admin/users", "")
	in.ExpectContains = private
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("decision = %+v", res.Decision)
	}
	if res.ProofKind != ProofPrivate || res.ProofHash != hashOf(private) {
		t.Fatalf("proof = %s %s", res.ProofKind, res.ProofHash)
	}
	if strings.Contains(res.Decision.Reason, private) {
		t.Fatal("raw private value in reason")
	}
}

func TestDefendedReadNotConfirmed(t *testing.T) {
	_, srv, marker, _ := setup(t)
	res, err := Run(context.Background(), readInput(srv, "/safe/admin/users", marker))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed || res.Decision.Reportable {
		t.Fatalf("decision = %+v, want NOT_CONFIRMED", res.Decision)
	}
	if res.Decision.Rule != RuleRefused {
		t.Fatalf("rule = %s", res.Decision.Rule)
	}
}

func TestPublicRouteInconclusive(t *testing.T) {
	_, srv, marker, _ := setup(t)
	res, err := Run(context.Background(), readInput(srv, "/public/admin/users", marker))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != RulePublicAccess {
		t.Fatalf("decision = %+v, want INCONCLUSIVE public", res.Decision)
	}
}

func TestReflectionControlDowngrades(t *testing.T) {
	l, srv, marker, _ := setup(t)
	l.echoControl = true
	res, err := Run(context.Background(), readInput(srv, "/vuln/admin/users", marker))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != RuleReflected {
		t.Fatalf("decision = %+v, want INCONCLUSIVE reflected", res.Decision)
	}
}

func TestNoProofServedIsInconclusiveNeverConfirmed(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := readInput(srv, "/vuln/admin/users", "")
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != RuleServedUnproven {
		t.Fatalf("decision = %+v, want INCONCLUSIVE unproven", res.Decision)
	}
	// Defended without proof is still NOT_CONFIRMED.
	in.Request.URL = srv.URL + "/safe/admin/users"
	res, err = Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("defended no-proof decision = %+v", res.Decision)
	}
}

func TestBaselineFailureStopsBeforeLowTraffic(t *testing.T) {
	l, srv, marker, _ := setup(t)
	in := readInput(srv, "/safe/admin/users", marker)
	// "Admin" identity carries neither admin nor low auth
	// (carrying the low credential itself is now refused in
	// validate as a manufactured-proof shape, wave 17).
	in.Admin = models.Identity{Label: "admin", AuthHeaders: map[string]string{"Authorization": authValue("mallory")}}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != RuleBaselineFailed {
		t.Fatalf("decision = %+v", res.Decision)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits != 1 {
		t.Fatalf("hits = %d, want exactly the admin baseline leg", l.hits)
	}
}

func TestTemplatedStateWriteConfirmedAndCleaned(t *testing.T) {
	l, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/vuln/admin/widgets",
			RequestBody:    `{"name":"{{marker}}"}`,
			RequestHeaders: []models.HeaderRecord{{Name: "Content-Type", Present: true, Value: "application/json"}},
		},
		VerifyURL: srv.URL + "/vuln/admin/widgets-list",
		Restore: &models.Exchange{
			Method: "DELETE", URL: srv.URL + "/vuln/admin/widgets/{{marker}}",
		},
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable ||
		res.Decision.Rule != RuleStateEffect {
		t.Fatalf("decision = %+v", res.Decision)
	}
	if !res.CleanupApplicable || !res.CleanupVerified {
		t.Fatalf("cleanup = %v %q", res.CleanupVerified, res.CleanupDetail)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.widgets) != 0 {
		t.Fatalf("widgets left behind: %v", l.widgets)
	}
}

func TestTemplatedStateWriteDefended(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/safe/admin/widgets",
			RequestBody: `{"name":"{{marker}}"}`,
		},
		VerifyURL: srv.URL + "/safe/admin/widgets-list",
		Restore:   &models.Exchange{Method: "DELETE", URL: srv.URL + "/safe/admin/widgets/{{marker}}"},
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	// The admin baseline creates its widget; the low
	// identity is refused and its fresh marker never
	// appears in the admin read-back. Attribution via
	// per-leg markers is what keeps this NOT_CONFIRMED.
	if res.Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("decision = %+v, want NOT_CONFIRMED", res.Decision)
	}
}

func TestFixedEffectWithRestoreConfirmed(t *testing.T) {
	l, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/promote", RequestBody: `{}`},
		ExpectContains: "promoted-" + "role-value",
		VerifyURL:      srv.URL + "/vuln/admin/state",
		Restore:        &models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/demote", RequestBody: `{}`},
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("decision = %+v", res.Decision)
	}
	if !res.CleanupVerified {
		t.Fatalf("cleanup not verified: %q", res.CleanupDetail)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.role != "user" {
		t.Fatalf("role left as %q after cleanup", l.role)
	}
}

func TestFixedEffectDefendedNotConfirmed(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "POST", URL: srv.URL + "/safe/admin/promote", RequestBody: `{}`},
		ExpectContains: "promoted-" + "role-value",
		VerifyURL:      srv.URL + "/safe/admin/state",
		Restore:        &models.Exchange{Method: "POST", URL: srv.URL + "/safe/admin/demote", RequestBody: `{}`},
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.NotConfirmed {
		t.Fatalf("decision = %+v, want NOT_CONFIRMED (admin baseline effect must not be attributed to low)", res.Decision)
	}
}

func TestExpectAbsentDeleteConfirmed(t *testing.T) {
	l, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:      models.Exchange{Method: "DELETE", URL: srv.URL + "/vuln/admin/item"},
		ExpectAbsent: l.itemValue,
		VerifyURL:    srv.URL + "/vuln/admin/item-state",
		Restore:      &models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/item/restore", RequestBody: `{}`},
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("decision = %+v", res.Decision)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.itemPresent {
		t.Fatal("item not restored after probe")
	}
}

func TestRefusalsBeforeTraffic(t *testing.T) {
	l, srv, marker, _ := setup(t)
	cases := map[string]Input{
		"write without opt-in": {
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request:   models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/widgets", RequestBody: `{"name":"{{marker}}"}`},
			VerifyURL: srv.URL + "/vuln/admin/widgets-list",
		},
		"out of scope host": {
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{Method: "GET", URL: "http://example.com/admin/users"},
			Marker:  marker,
		},
		"out of scope verify URL": {
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request:   models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/widgets", RequestBody: `{"name":"{{marker}}"}`},
			VerifyURL: "http://example.com/admin/widgets-list",
		},
		"fixed effect without restore": {
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/promote"},
			ExpectContains: "promoted-" + "role-value",
			VerifyURL:      srv.URL + "/vuln/admin/state",
		},
		"proof value in request": {
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{Method: "GET", URL: srv.URL + "/vuln/admin/users?note=" + marker},
			Marker:  marker,
		},
		"auth header recorded": {
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{Method: "GET", URL: srv.URL + "/vuln/admin/users",
				RequestHeaders: []models.HeaderRecord{{Name: "Authorization", Present: true, Value: authValue("admin")}}},
			Marker: marker,
		},
		"templated without verify": {
			Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{Method: "POST", URL: srv.URL + "/vuln/admin/widgets", RequestBody: `{"name":"{{marker}}"}`},
		},
		"same identity": {
			Engine: engine(false), Admin: adminIdentity(), Low: adminIdentity(),
			Request: models.Exchange{Method: "GET", URL: srv.URL + "/vuln/admin/users"},
			Marker:  marker,
		},
		"short expect value": {
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "GET", URL: srv.URL + "/vuln/admin/users"},
			ExpectContains: "short",
		},
	}
	for name, in := range cases {
		if _, err := Run(context.Background(), in); err == nil {
			t.Errorf("%s: expected refusal, got nil error", name)
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hits != 0 {
		t.Fatalf("refusals sent %d requests, want 0", l.hits)
	}
}

func TestJudgeRunTable(t *testing.T) {
	base := RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: ProofCanary, ProofHash: strings.Repeat("a", 64),
		BaselineOK: true,
		Unauth:     legObs{Status: 401},
	}
	cases := []struct {
		name   string
		mutate func(*RunObservation)
		want   oracle.Verdict
		rule   string
	}{
		{"proof served", func(o *RunObservation) { o.Low = legObs{Status: 200, ProofPresent: true} },
			oracle.Confirmed, RulePrivilegedProof},
		{"proof leaked in 403 body", func(o *RunObservation) { o.Low = legObs{Status: 403, ProofPresent: true} },
			oracle.Confirmed, RulePrivilegedProof},
		{"refused", func(o *RunObservation) { o.Low = legObs{Status: 403} },
			oracle.NotConfirmed, RuleRefused},
		{"validation refusal vs baseline", func(o *RunObservation) { o.Low = legObs{Status: 422} },
			oracle.NotConfirmed, RuleRefused},
		{"served without proof", func(o *RunObservation) { o.Low = legObs{Status: 200} },
			oracle.NotConfirmed, RuleNoProof},
		{"server error", func(o *RunObservation) { o.Low = legObs{Status: 500} },
			oracle.Inconclusive, RuleServerError},
		{"redirect", func(o *RunObservation) { o.Low = legObs{Status: 302} },
			oracle.Inconclusive, RuleRedirect},
		{"transport", func(o *RunObservation) { o.Low = legObs{TransportErr: "boom"} },
			oracle.Inconclusive, RuleTransportError},
		{"public proof", func(o *RunObservation) {
			o.Low = legObs{Status: 200, ProofPresent: true}
			o.Unauth = legObs{Status: 200, ProofPresent: true}
		}, oracle.Inconclusive, RulePublicAccess},
		{"unauth control failed", func(o *RunObservation) {
			o.Low = legObs{Status: 200, ProofPresent: true}
			o.Unauth = legObs{Status: 500}
		}, oracle.Inconclusive, RuleControlFailed},
		{"no proof kind served", func(o *RunObservation) {
			o.ProofKind = ProofNone
			o.Low = legObs{Status: 200}
		}, oracle.Inconclusive, RuleServedUnproven},
		{"no proof kind validation", func(o *RunObservation) {
			o.ProofKind = ProofNone
			o.Low = legObs{Status: 422}
		}, oracle.Inconclusive, RuleServedUnproven},
		{"state effect", func(o *RunObservation) {
			o.ProofKind = ProofState
			o.Low = legObs{Status: 201, EffectPresent: true}
		}, oracle.Confirmed, RuleStateEffect},
		{"state no effect 200", func(o *RunObservation) {
			o.ProofKind = ProofState
			o.Low = legObs{Status: 200}
		}, oracle.NotConfirmed, RuleNoProof},
		{"state already effected", func(o *RunObservation) {
			o.ProofKind = ProofState
			o.Low = legObs{PreStateWrong: true, Skipped: true}
		}, oracle.Inconclusive, RuleAlreadyEffected},
		{"state unauth effect", func(o *RunObservation) {
			o.ProofKind = ProofState
			o.Low = legObs{Status: 201, EffectPresent: true}
			o.Unauth = legObs{Status: 201, EffectPresent: true}
		}, oracle.Inconclusive, RulePublicAccess},
	}
	for _, tc := range cases {
		obs := base
		tc.mutate(&obs)
		d := JudgeRun(obs)
		if d.Verdict != tc.want || d.Rule != tc.rule {
			t.Errorf("%s: got %s/%s, want %s/%s (%s)", tc.name, d.Verdict, d.Rule, tc.want, tc.rule, d.Reason)
		}
		if d.Class != oracle.ClassFunctionLevel {
			t.Errorf("%s: class = %s", tc.name, d.Class)
		}
		if d.Reportable {
			t.Errorf("%s: single run must never be reportable", tc.name)
		}
	}
}

func TestTemplatedWithoutRestoreCleanupUnverified(t *testing.T) {
	l, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/vuln/admin/widgets",
			RequestBody: `{"name":"{{marker}}"}`,
		},
		VerifyURL: srv.URL + "/vuln/admin/widgets-list",
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("decision = %+v", res.Decision)
	}
	if res.CleanupVerified {
		t.Fatal("cleanup must be unverified without restore")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// Admin + two low-privilege canaries left behind;
	// unauthenticated created nothing.
	if len(l.widgets) != 3 {
		t.Fatalf("widgets = %v, want 3 left canaries", l.widgets)
	}
}

func TestRestoreFailureCleanupLoud(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/vuln/admin/widgets",
			RequestBody: `{"name":"{{marker}}"}`,
		},
		VerifyURL: srv.URL + "/vuln/admin/widgets-list",
		// Restore deletes from the wrong collection:
		// read-back must catch the leftover canary.
		Restore: &models.Exchange{Method: "DELETE", URL: srv.URL + "/safe/admin/widgets/{{marker}}"},
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.CleanupVerified || !strings.Contains(res.CleanupDetail, "CLEANUP FAILED") {
		t.Fatalf("cleanup = %v %q", res.CleanupVerified, res.CleanupDetail)
	}
}

func TestBaselineNoProofStops(t *testing.T) {
	l, srv, _, _ := setup(t)
	other, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), readInput(srv, "/vuln/admin/users", other))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != RuleBaselineFailed {
		t.Fatalf("decision = %+v", res.Decision)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lowHits != 0 {
		t.Fatalf("low-privilege traffic sent after baseline failure: %d", l.lowHits)
	}
}

func TestVerifyUnreadableBaseline(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request: models.Exchange{
			Method: "POST", URL: srv.URL + "/vuln/admin/widgets",
			RequestBody: `{"name":"{{marker}}"}`,
		},
		VerifyURL: srv.URL + "/admin/broken",
	}
	res, err := Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != RuleBaselineFailed {
		t.Fatalf("decision = %+v", res.Decision)
	}
}

func TestValidateTable(t *testing.T) {
	_, srv, marker, _ := setup(t)
	valid := readInput(srv, "/vuln/admin/users", marker)
	cases := map[string]func(*Input){
		"nil engine":     func(in *Input) { in.Engine = nil },
		"reserved label": func(in *Input) { in.Low.Label = UnauthenticatedLabel },
		"bad method":     func(in *Input) { in.Request.Method = "TRACE" },
		"empty URL":      func(in *Input) { in.Request.URL = "" },
		"invalid marker": func(in *Input) { in.Marker = "not-a-marker" },
		"marker and expect": func(in *Input) {
			in.ExpectContains = "admin-only-" + "private-value"
		},
		"contains and absent": func(in *Input) {
			in.Marker = ""
			in.ExpectContains = "some-" + "expected-value"
			in.ExpectAbsent = "other-" + "expected-value"
		},
		"absent without verify": func(in *Input) {
			in.Marker = ""
			in.ExpectAbsent = "some-" + "expected-value"
		},
		"verify without expectation": func(in *Input) {
			in.Marker = ""
			in.VerifyURL = srv.URL + "/vuln/admin/widgets-list"
		},
		"restore without verify": func(in *Input) {
			in.Restore = &models.Exchange{Method: "DELETE", URL: srv.URL + "/vuln/admin/widgets/x"}
		},
		"restore write without opt-in": func(in *Input) {
			in.Request.Method = "POST"
			in.Request.URL = srv.URL + "/vuln/admin/widgets"
			in.Request.RequestBody = `{"name":"{{marker}}"}`
			in.Marker = ""
			in.VerifyURL = srv.URL + "/vuln/admin/widgets-list"
			in.Restore = &models.Exchange{Method: "DELETE", URL: srv.URL + "/vuln/admin/widgets/{{marker}}"}
		},
	}
	for name, mutate := range cases {
		in := valid
		mutate(&in)
		if _, err := Run(context.Background(), in); err == nil {
			t.Errorf("%s: expected refusal", name)
		}
	}
}

func TestJudgeRunControlsExtra(t *testing.T) {
	base := RunObservation{
		AdminLabel: "admin", LowLabel: "bob", Method: "GET",
		ProofKind: ProofCanary, ProofHash: strings.Repeat("b", 64),
		BaselineOK: true, Unauth: legObs{Status: 401},
		Low: legObs{Status: 200, ProofPresent: true},
	}
	obs := base
	obs.BaselineOK = false
	obs.BaselineReason = "baseline broke"
	if d := JudgeRun(obs); d.Rule != RuleBaselineFailed {
		t.Errorf("baseline rule = %s", d.Rule)
	}
	obs = base
	obs.ReflectionEcho = true
	if d := JudgeRun(obs); d.Rule != RuleReflected {
		t.Errorf("reflection rule = %s", d.Rule)
	}
	obs = base
	obs.ReflectionFailed = true
	if d := JudgeRun(obs); d.Rule != RuleControlFailed {
		t.Errorf("reflection-failed rule = %s", d.Rule)
	}
	obs = base
	obs.ProofKind = ProofState
	obs.Low = legObs{Status: 201, EffectPresent: true}
	obs.Unauth = legObs{Skipped: true}
	if d := JudgeRun(obs); d.Rule != RuleControlFailed {
		t.Errorf("state unauth-skipped rule = %s", d.Rule)
	}
	obs.Low = legObs{VerifyUnreadable: true}
	if d := JudgeRun(obs); d.Rule != RuleStateAmbiguous {
		t.Errorf("state unreadable rule = %s", d.Rule)
	}
	obs.Low = legObs{Status: 503}
	if d := JudgeRun(obs); d.Rule != RuleServerError {
		t.Errorf("state 5xx rule = %s", d.Rule)
	}
	obs.Low = legObs{Status: 302}
	if d := JudgeRun(obs); d.Rule != RuleRedirect {
		t.Errorf("state redirect rule = %s", d.Rule)
	}
}
