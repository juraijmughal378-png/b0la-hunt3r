package bfla

// Lane K wave2 (2026-12-30): false-confirmed BFLA probes —
// duplicate-key state verify read-backs, shared-with
// folding, and secret leakage via escaped spellings.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// State proof: the low action is refused and changes
// nothing, but the post-action admin read-back carries
// the effect value only under a shadowed duplicate key
// (last-wins parsers see null). That must not confirm.
func TestWave2StateVerifyDuplicateKeyNoConfirm(t *testing.T) {
	effect := "privileged-effect-value"
	// mode: 0 = no effect, 1 = clean effect, 2 = effect
	// only under a shadowed duplicate key.
	var mode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/state":
			if r.Method == http.MethodPut {
				mode.Store(0)
				fmt.Fprint(w, `{"effect":null}`)
				return
			}
			switch mode.Load() {
			case 1:
				fmt.Fprintf(w, `{"effect":%q}`, effect)
			case 2:
				fmt.Fprintf(w, `{"effect":%q,"effect":null}`, effect)
			default:
				fmt.Fprint(w, `{"effect":null}`)
			}
		case "/admin/do":
			auth := r.Header.Get("Authorization")
			switch {
			case strings.Contains(auth, "admin"):
				mode.Store(1)
				fmt.Fprintf(w, `{"effect":%q}`, effect)
			case strings.Contains(auth, "bob"):
				// Refused and changes nothing, but the
				// read-back shape flips to the duplicate
				// audit echo.
				mode.Store(2)
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
			default:
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, `{"error":"forbidden"}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/admin/state"}
	res, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "POST", URL: srv.URL + "/admin/do"},
		ExpectContains: effect,
		VerifyURL:      srv.URL + "/admin/state",
		Restore:        &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict == oracle.Confirmed {
		t.Fatalf("duplicate-key read-back confirmed: %+v", res.Decision)
	}
}

// Positive control: a clean (non-duplicate) effect
// read-back after a genuinely vulnerable low action
// still confirms.
func TestWave2StateVerifyCleanEffectConfirms(t *testing.T) {
	effect := "privileged-effect-value"
	var effected atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/state":
			if r.Method == http.MethodPut {
				effected.Store(false)
				fmt.Fprint(w, `{"effect":null}`)
				return
			}
			if effected.Load() {
				fmt.Fprintf(w, `{"effect":%q}`, effect)
			} else {
				fmt.Fprint(w, `{"effect":null}`)
			}
		case "/admin/do":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			effected.Store(true)
			fmt.Fprintf(w, `{"effect":%q}`, effect)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	restore := models.Exchange{Method: "PUT", URL: srv.URL + "/admin/state"}
	res, err := Run(context.Background(), Input{
		Engine: engine(true), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "POST", URL: srv.URL + "/admin/do"},
		ExpectContains: effect,
		VerifyURL:      srv.URL + "/admin/state",
		Restore:        &restore,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed {
		t.Fatalf("clean vulnerable state proof: %+v", res.Decision)
	}
}

func TestWave2TraceNeverLeaksEscapedSecrets(t *testing.T) {
	proof := "admin-only-private-value"
	// JSON unicode-escape and HTML-entity spellings of
	// the proof, as a server echo might emit them.
	unicodeEscaped := `admin-only\u002dprivate\u002dvalue`
	entityEscaped := `&#97;dmin-only-private-value`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/b0la-negative-control" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, `{"proof":%q,"u":"%s","e":"%s"}`, proof, unicodeEscaped, entityEscaped)
	}))
	defer srv.Close()
	res, err := Run(context.Background(), Input{
		Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
		Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/users"},
		ExpectContains: proof,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.Verdict != oracle.Confirmed {
		t.Fatalf("positive control decision: %+v", res.Decision)
	}
	for _, leg := range res.Legs {
		for _, leak := range []string{proof, unicodeEscaped, entityEscaped} {
			if strings.Contains(leg.Trace, leak) {
				t.Errorf("escaped secret %q leaked in %s trace:\n%s", leak, leg.Name, leg.Trace)
			}
		}
	}
	if strings.Contains(res.Decision.Reason, unicodeEscaped) {
		t.Errorf("escaped secret leaked in reason: %q", res.Decision.Reason)
	}
}

func TestWave2SharedWithFoldingNoConfirm(t *testing.T) {
	proof := "admin-only-private-value"
	for name, shared := range map[string]string{
		"uppercase": "BOB",
		"fullwidth": "ｂｏｂ",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/b0la-negative-control" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			fmt.Fprintf(w, `{"proof":%q,"shared_with":[%q]}`, proof, shared)
		}))
		res, err := Run(context.Background(), Input{
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/users"},
			ExpectContains: proof,
		})
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Decision.Verdict == oracle.Confirmed {
			t.Errorf("%s: shared-with-%s confirmed: %+v", name, shared, res.Decision)
		}
	}
}

// Shared credential in cookie-pair spelling: the admin
// session cookie riding among other pairs in the low
// identity's Cookie value is still the admin credential.
func TestWave2SharedCredentialCookiePairRefused(t *testing.T) {
	_, srv, _, _ := setup(t)
	in := hardeningInput(srv)
	in.Admin.Cookies = map[string]string{"session": "admin-session-value"}
	in.Low.Cookies = map[string]string{"Cookie": "theme=dark; session=admin-session-value"}
	if err := in.validate(); err == nil {
		t.Fatal("cookie-pair shared credential accepted")
	}
	// Positive control: distinct pair values pass.
	in = hardeningInput(srv)
	in.Admin.Cookies = map[string]string{"session": "admin-session-value"}
	in.Low.Cookies = map[string]string{"Cookie": "theme=dark; session=bob-session-value"}
	if err := in.validate(); err != nil {
		t.Fatalf("distinct cookie pair refused: %v", err)
	}
}

func TestWave2VerifyPresenceAmbiguousShapes(t *testing.T) {
	proof := "privileged-effect-value"
	mk := func(body string) (bool, bool) {
		return verifyPresence(replay.Result{Exchange: models.Exchange{Status: 200, ResponseBody: body}}, proof)
	}
	for name, body := range map[string]string{
		"duplicate":  `{"effect":"` + proof + `","effect":null}`,
		"trailing":   `{"effect":null} {"effect":"` + proof + `"}`,
		"malformed":  `{"effect":"` + proof + `"`,
		"nested dup": `{"a":{"effect":"` + proof + `","effect":null}}`,
	} {
		if _, readable := mk(body); readable {
			t.Errorf("%s: readable, want unreadable", name)
		}
	}
	// Positive controls: clean JSON and plain text stay readable.
	if present, readable := mk(`{"effect":"` + proof + `"}`); !present || !readable {
		t.Errorf("clean JSON: present=%v readable=%v", present, readable)
	}
	if present, readable := mk("effect: " + proof); !present || !readable {
		t.Errorf("plain text: present=%v readable=%v", present, readable)
	}
	if present, readable := mk(`{"effect":null}`); present || !readable {
		t.Errorf("clean absent: present=%v readable=%v", present, readable)
	}
}

func TestWave2MaskEscapedValueSpellings(t *testing.T) {
	v := "admin-only-private-value"
	for name, s := range map[string]string{
		"hex entity":   "x &#x61;dmin-only-private-value y",
		"named hyphen": "x admin&hyphen;only-private-value y",
		"full unicode": `x \u0061\u0064\u006d\u0069\u006e-only-private-value y`,
	} {
		got := maskEscapedValue(s, v, "MASK")
		if strings.Contains(got, "dmin") || !strings.Contains(got, "MASK") {
			t.Errorf("%s: got %q", name, got)
		}
	}
	// Ordinary text untouched.
	if got := maskEscapedValue("nothing here", v, "MASK"); got != "nothing here" {
		t.Errorf("ordinary text changed: %q", got)
	}
}
