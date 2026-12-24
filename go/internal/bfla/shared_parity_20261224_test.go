package bfla

// Lane AL (2026-12-24): shared-object parity. Replay
// (oracle.Judge), verify-write (stateverify pre-state)
// and gql-live (Judge + stateverify) all downgrade a
// proof object that declares itself public or shared
// with the accessed-as identity. Verify-action's
// response proof did not: a marker inside an object
// declaring shared_with the low identity confirmed as
// BFLA. These tests pin the downgrade (and its bounds:
// third-party share, sibling declaration and denied
// veto still confirm).

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// sharedLab serves adminBody to the admin and lowBody
// to bob; unauthenticated gets 401 (so the public
// control stays clean and only the declaration can
// downgrade).
func sharedLab(t *testing.T, adminBody, lowBody string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/doc" {
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
			return
		}
		switch {
		case isAdmin(r):
			fmt.Fprint(w, adminBody)
		case r.Header.Get("Authorization") == authValue("bob"):
			fmt.Fprint(w, lowBody)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthenticated"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestSharedDeclarationDowngradesResponseProof(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	private := "admin-only-" + "private-value"
	cases := []struct {
		name       string
		adminBody  string
		lowBody    string
		marker     string
		expect     string
		wantRule   string
		wantReport bool
	}{
		{
			name:      "shared with low identity",
			adminBody: fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["bob"]}}`, marker),
			lowBody:   fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["bob"]}}`, marker),
			marker:    marker, wantRule: oracle.RuleSharedBaseline,
		},
		{
			name:      "viewer share legitimises read",
			adminBody: fmt.Sprintf(`{"doc":{"note":%q,"viewers":["bob"]}}`, marker),
			lowBody:   fmt.Sprintf(`{"doc":{"note":%q,"viewers":["bob"]}}`, marker),
			marker:    marker, wantRule: oracle.RuleSharedBaseline,
		},
		{
			name:      "public declaration, auth still required",
			adminBody: fmt.Sprintf(`{"doc":{"note":%q,"visibility":"public"}}`, marker),
			lowBody:   fmt.Sprintf(`{"doc":{"note":%q,"visibility":"public"}}`, marker),
			marker:    marker, wantRule: RulePublicAccess,
		},
		{
			name:      "admin baseline declares, low view strips",
			adminBody: fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["bob"]}}`, marker),
			lowBody:   fmt.Sprintf(`{"doc":{"note":%q}}`, marker),
			marker:    marker, wantRule: oracle.RuleSharedBaseline,
		},
		{
			name:      "private value in shared object",
			adminBody: fmt.Sprintf(`{"doc":{"secret_field":%q,"shared_with":["bob"]}}`, private),
			lowBody:   fmt.Sprintf(`{"doc":{"secret_field":%q,"shared_with":["bob"]}}`, private),
			expect:    private, wantRule: oracle.RuleSharedBaseline,
		},
		{
			name:      "shared with third party only still confirms",
			adminBody: fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["carol"]}}`, marker),
			lowBody:   fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["carol"]}}`, marker),
			marker:    marker, wantRule: RulePrivilegedProof, wantReport: true,
		},
		{
			name:      "public sibling does not downgrade marker object",
			adminBody: fmt.Sprintf(`{"docs":[{"note":"hello","visibility":"public"},{"note":%q}]}`, marker),
			lowBody:   fmt.Sprintf(`{"docs":[{"note":"hello","visibility":"public"},{"note":%q}]}`, marker),
			marker:    marker, wantRule: RulePrivilegedProof, wantReport: true,
		},
		{
			name:      "denied veto beats share",
			adminBody: fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["bob"],"denied_users":["bob"]}}`, marker),
			lowBody:   fmt.Sprintf(`{"doc":{"note":%q,"shared_with":["bob"],"denied_users":["bob"]}}`, marker),
			marker:    marker, wantRule: RulePrivilegedProof, wantReport: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := sharedLab(t, tc.adminBody, tc.lowBody)
			in := Input{
				Engine: engine(false), Admin: adminIdentity(), Low: lowIdentity(),
				Request:        models.Exchange{Method: "GET", URL: srv.URL + "/admin/doc"},
				Marker:         tc.marker,
				ExpectContains: tc.expect,
			}
			res, err := Run(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			d := res.Decision
			if d.Rule != tc.wantRule || d.Reportable != tc.wantReport {
				t.Fatalf("decision = %s/%s reportable=%v, want rule %s reportable=%v (%s)",
					d.Verdict, d.Rule, d.Reportable, tc.wantRule, tc.wantReport, d.Reason)
			}
			if tc.wantReport && d.Verdict != oracle.Confirmed {
				t.Fatalf("verdict = %s, want CONFIRMED", d.Verdict)
			}
			if !tc.wantReport && d.Verdict != oracle.Inconclusive {
				t.Fatalf("verdict = %s, want INCONCLUSIVE", d.Verdict)
			}
		})
	}
}
