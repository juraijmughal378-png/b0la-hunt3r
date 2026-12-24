package bfla

// Adversarial review lane F (2026-12-24): BFLA bound
// wiring. The binder must attest the method + function
// URL the low-privilege legs actually invoked. Three
// shapes broke that: a recorded b0la_cache_buster
// parameter (operator data a server may key behaviour
// on) was stripped from both runs after ReplayFresh
// replaced it on the second, erasing a real parameter
// change; a method-override header in the low identity
// material changed the effective verb while the binder
// attested the outer method; and an _method tunnel in
// the recorded URL/body did the same. Controls pin the
// legitimate shapes that must keep confirming: a fresh
// cache-buster minted by ReplayFresh, an identical
// recorded buster in state mode (no fresh leg), and a
// templated marker riding in the action URL query.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

const reviewPrivate = "admin-only-private-value-4c2e"

// reviewProofServer serves the private proof to any
// authenticated identity on /admin/report and refuses
// the unauthenticated control: a genuine BFLA shape
// unless the request identity itself is being changed
// between legs.
func reviewProofServer(t *testing.T, hits *int, mu *sync.Mutex) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		*hits++
		mu.Unlock()
		if r.URL.Path == "/b0la-negative-control" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
			return
		}
		if !isAuthed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
			return
		}
		fmt.Fprintf(w, `{"report":%q}`, reviewPrivate)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func reviewInput(srv *httptest.Server, rawURL string) Input {
	return Input{
		Engine:         engine(true),
		Admin:          adminIdentity(),
		Low:            lowIdentity(),
		Request:        models.Exchange{Method: "GET", URL: srv.URL + rawURL},
		ExpectContains: reviewPrivate,
	}
}

// A recorded b0la_cache_buster is not minted by
// ReplayFresh on the first leg: the server may select
// the object/function by it, and ReplayFresh replacing
// it on the second leg changes the request. Stripping
// it from both bindings manufactured a reproduction.
func TestReviewBoundRecordedCacheBusterNotErased(t *testing.T) {
	for _, suffix := range []string{
		"/admin/report?b0la_cache_buster=2-1",
		"/admin/report?B0LA_CACHE_BUSTER=2-1",
		"/admin/report?b0la_cache_buster[]=2-1",
		"/admin/report?%62%30la_cache_buster=2-1",
		"/admin/report?view=full&b0la_cache_buster=2-1",
	} {
		t.Run(suffix, func(t *testing.T) {
			hits := 0
			srv := reviewProofServer(t, &hits, &sync.Mutex{})
			res, err := Run(context.Background(), reviewInput(srv, suffix))
			if err != nil {
				t.Fatal(err)
			}
			if res.Decision.Verdict == oracle.Confirmed || res.Decision.Reportable {
				t.Fatalf("recorded cache-buster change must not confirm: %+v", res.Decision)
			}
			if res.Decision.Rule != oracle.RuleFunctionBindingMismatch {
				t.Fatalf("want %s, got %+v", oracle.RuleFunctionBindingMismatch, res.Decision)
			}
		})
	}

	// Control: no recorded buster — the buster
	// ReplayFresh mints on the second leg still folds
	// and the genuine finding confirms.
	hits := 0
	srv := reviewProofServer(t, &hits, &sync.Mutex{})
	res, err := Run(context.Background(), reviewInput(srv, "/admin/report?view=full"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
		t.Fatalf("fresh cache-buster control must confirm: %+v", res.Decision)
	}
}

// A method-override header in identity material is sent
// verbatim by the engine and can turn the low leg's
// effective verb into a different function than the
// admin baseline proved and the binder attests. The
// probe must refuse it before any traffic, on either
// identity, in any separator spelling.
func TestReviewBoundMethodOverrideIdentityRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"low override", func(in *Input) {
			in.Low.AuthHeaders["X-HTTP-Method-Override"] = "DELETE"
		}},
		{"admin override", func(in *Input) {
			in.Admin.AuthHeaders["x_method_override"] = "DELETE"
		}},
		{"low x-method", func(in *Input) {
			in.Low.AuthHeaders["X-Method"] = "DELETE"
		}},
		{"recorded request override header", func(in *Input) {
			in.Request.RequestHeaders = []models.HeaderRecord{
				{Name: "X-HTTP-Method-Override", Present: true, Value: "DELETE"},
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			srv := reviewProofServer(t, &hits, &sync.Mutex{})
			in := reviewInput(srv, "/admin/report")
			tc.mutate(&in)
			_, err := Run(context.Background(), in)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("want ErrInvalidInput, got %v", err)
			}
			if hits != 0 {
				t.Fatalf("refusal must precede traffic, server saw %d hits", hits)
			}
		})
	}
}

// An _method / method_override tunnel naming a verb
// other than the recorded method makes the effective
// function differ from the bound method (and lets a
// fresh cache-busted leg carry a tunnelled write).
// Refuse before traffic; the operator records the real
// method instead. A tunnel naming the same verb is the
// same function and stays allowed by validate.
func TestReviewBoundMethodTunnelRefused(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
	}{
		{"query tunnel", func(in *Input) {
			in.Request.URL += "?_method=DELETE"
		}},
		{"duplicate query tunnel hides write", func(in *Input) {
			in.Request.URL += "?_method=GET&_method=DELETE"
		}},
		{"matrix tunnel", func(in *Input) {
			in.Request.URL += ";_method=DELETE"
		}},
		{"method_override tunnel", func(in *Input) {
			in.Request.URL += "?method_override=DELETE"
		}},
		{"form body tunnel", func(in *Input) {
			in.Request.Method = "POST"
			in.Request.RequestBody = "_method=DELETE"
		}},
		{"json body tunnel", func(in *Input) {
			in.Request.Method = "POST"
			in.Request.RequestBody = `{"_method":"DELETE"}`
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := 0
			srv := reviewProofServer(t, &hits, &sync.Mutex{})
			in := reviewInput(srv, "/admin/report")
			tc.mutate(&in)
			_, err := Run(context.Background(), in)
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("want ErrInvalidInput, got %v", err)
			}
			if hits != 0 {
				t.Fatalf("refusal must precede traffic, server saw %d hits", hits)
			}
		})
	}

	hits := 0
	srv := reviewProofServer(t, &hits, &sync.Mutex{})
	in := reviewInput(srv, "/admin/report?_method=GET")
	if err := in.validate(); err != nil {
		t.Fatalf("same-verb tunnel must stay valid: %v", err)
	}
}

// Controls: templated marker in the action URL query
// (state proof) folds to the template and confirms;
// an identical recorded cache-buster in state mode
// (no fresh leg replaces it) binds literally and
// confirms. Neither may be broken by the fixes above.
func TestReviewBoundTemplatedQueryAndStateBusterConfirm(t *testing.T) {
	for _, tc := range []struct {
		name      string
		actionURL string
		body      string
	}{
		{"marker in query", "/admin/widgets?name={{marker}}", ""},
		{"marker in body, recorded buster in state mode",
			"/admin/widgets?b0la_cache_buster=2-1", `{"name":"{{marker}}"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			widgets := map[string]bool{}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/admin/widgets":
					if !isAuthed(r) {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					name := r.URL.Query().Get("name")
					if name == "" {
						var buf [256]byte
						n, _ := r.Body.Read(buf[:])
						body := string(buf[:n])
						if i := strings.Index(body, "b0la-canary-"); i >= 0 {
							name = body[i : i+len("b0la-canary-")+32]
						}
					}
					mu.Lock()
					widgets[name] = true
					mu.Unlock()
					w.WriteHeader(http.StatusCreated)
					fmt.Fprint(w, `{"created":true}`)
				case "/admin/widgets-list":
					if !isAdmin(r) {
						w.WriteHeader(http.StatusForbidden)
						return
					}
					mu.Lock()
					names := make([]string, 0, len(widgets))
					for n := range widgets {
						names = append(names, n)
					}
					mu.Unlock()
					fmt.Fprintf(w, `{"widgets":%q}`, strings.Join(names, ","))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			res, err := Run(context.Background(), Input{
				Engine:    engine(true),
				Admin:     adminIdentity(),
				Low:       lowIdentity(),
				Request:   models.Exchange{Method: "POST", URL: srv.URL + tc.actionURL, RequestBody: tc.body},
				VerifyURL: srv.URL + "/admin/widgets-list",
			})
			if err != nil {
				t.Fatal(err)
			}
			// No restore: templated proof needs none for
			// attribution, and cleanup state is reported
			// separately from the verdict. The bound
			// pair must confirm.
			if res.Decision.Verdict != oracle.Confirmed || !res.Decision.Reportable {
				t.Fatalf("want CONFIRMED reportable, got %+v (cleanup %q)",
					res.Decision, res.CleanupDetail)
			}
		})
	}
}
