package bfla

// Wave 14C: BFLA reflection/public controls see encoded
// spellings. A negative control that base64-encodes the
// junk proof value, or an unauthenticated leg that serves
// the proof hex-encoded, used to read as clean controls
// beside a raw-spelling low-privilege leak.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

func TestWave14CEncodedControlsDowngrade(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		unauthBody string
		echoB64    bool
		rule       string
	}{
		"base64 reflection echo": {echoB64: true, rule: RuleReflected},
		"hex public proof": {
			unauthBody: `{"note":"` + hex.EncodeToString([]byte(marker)) + `"}`,
			rule:       RulePublicAccess,
		},
	} {
		mux := http.NewServeMux()
		mux.HandleFunc("/admin/users", func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") == "" && tc.unauthBody != "" {
				fmt.Fprint(w, tc.unauthBody)
				return
			}
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			fmt.Fprintf(w, `{"body":"%s"}`, marker)
		})
		mux.HandleFunc("/b0la-negative-control", func(w http.ResponseWriter, r *http.Request) {
			if tc.echoB64 {
				fmt.Fprintf(w, `{"echo":"%s"}`,
					base64.StdEncoding.EncodeToString([]byte(r.URL.Query().Get("test"))))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		})
		srv := httptest.NewServer(mux)
		res, err := Run(context.Background(), Input{
			Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
			Request: models.Exchange{Method: "GET", URL: srv.URL + "/admin/users"},
			Marker:  marker,
		})
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if res.Decision.Verdict != oracle.Inconclusive || res.Decision.Rule != tc.rule ||
			res.Decision.Reportable {
			t.Errorf("%s: got %+v, want INCONCLUSIVE/%s", name, res.Decision, tc.rule)
		}
	}
}
