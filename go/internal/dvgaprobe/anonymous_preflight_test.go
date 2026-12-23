package dvgaprobe

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// runProbeFake runs the probe against a caller-shaped
// fake so anonymous-leg modes can be exercised.
func runProbeFake(t *testing.T, fake *fakeDVGA, mutate func(*Config)) []Result {
	t.Helper()
	if fake.pastes == nil {
		fake.pastes = map[int]*fakePaste{}
	}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	cfg := Config{
		Endpoint: srv.URL + "/graphql",
		Owner:    Identity{Label: "alice", Headers: map[string]string{"X-Lab-User": "alice"}},
		As:       Identity{Label: "bob", Headers: map[string]string{"X-Lab-User": "bob"}},
		Marker:   "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	results, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return results
}

func fullPreflight() Preflight {
	return Preflight{
		AuthorisedLab:           true,
		OperatorStartedLoopback: true,
		WritesInScope:           true,
		DisposableAccounts:      true,
		CleanupAccepted:         true,
	}
}

// The 3x3 leg matrix: an anonymous confirmation is
// unauthenticated disclosure (broader than BOLA, never
// labelled cross-account), a cross-account confirmation
// beside a dirty anonymous leg is a candidate only.
func TestClassifyLegsMatrix(t *testing.T) {
	C, N, I := oracle.Confirmed, oracle.NotConfirmed, oracle.Inconclusive
	cases := []struct {
		cross, anon oracle.Verdict
		verdict     oracle.Verdict
		class       oracle.Class
		classif     Classification
		reportable  bool
	}{
		{C, C, C, ClassUnauthenticatedRead, ClassificationUnauthenticatedDisclosure, true},
		{C, N, C, oracle.ClassObjectRead, ClassificationCrossAccountBOLA, true},
		{C, I, I, "", ClassificationCandidate, false},
		{N, C, C, ClassUnauthenticatedRead, ClassificationUnauthenticatedDisclosure, true},
		{N, N, N, "", ClassificationDefended, false},
		{N, I, I, "", ClassificationCandidate, false},
		{I, C, C, ClassUnauthenticatedRead, ClassificationUnauthenticatedDisclosure, true},
		{I, N, I, "", ClassificationCandidate, false},
		{I, I, I, "", ClassificationCandidate, false},
	}
	for _, tc := range cases {
		verdict, class, classif, reportable := classifyLegs(tc.cross, tc.anon, oracle.ClassObjectRead)
		if verdict != tc.verdict || class != tc.class ||
			classif != tc.classif || reportable != tc.reportable {
			t.Errorf("cross=%s anon=%s: got %s/%q/%s/%v want %s/%q/%s/%v",
				tc.cross, tc.anon, verdict, class, classif, reportable,
				tc.verdict, tc.class, tc.classif, tc.reportable)
		}
	}
	// Write/delete base classes map to their own
	// unauthenticated classes, never the read class.
	if _, class, _, _ := classifyLegs(N, C, oracle.ClassObjectWrite); class != ClassUnauthenticatedWrite {
		t.Errorf("unauth write class = %q", class)
	}
	if _, class, _, _ := classifyLegs(N, C, oracle.ClassObjectDelete); class != ClassUnauthenticatedDelete {
		t.Errorf("unauth delete class = %q", class)
	}
}

// Vulnerable to everyone: anonymous leg confirms, so
// every path is unauthenticated disclosure — calling it
// cross-account BOLA would understate the exposure.
func TestProbeAnonymousDisclosureNotBOLA(t *testing.T) {
	for _, r := range runProbeFake(t, &fakeDVGA{}, nil) {
		if r.Verdict != oracle.Confirmed || !r.Reportable ||
			r.Classification != ClassificationUnauthenticatedDisclosure ||
			r.AnonymousVerdict != oracle.Confirmed ||
			r.CrossAccountVerdict != oracle.Confirmed ||
			!strings.HasPrefix(string(r.Class), "unauthenticated_") {
			t.Errorf("%s: want CONFIRMED unauthenticated disclosure, got %+v", r.Path, r)
		}
		if !strings.Contains(r.Reason, "anonymous") {
			t.Errorf("%s: reason must name the anonymous leg: %q", r.Path, r.Reason)
		}
	}
}

// Authenticated cross-account access only (anonymous
// refused): the one shape that is cross-account BOLA.
func TestProbeCrossAccountOnlyIsBOLA(t *testing.T) {
	for _, r := range runProbeFake(t, &fakeDVGA{defendAnon: true}, nil) {
		if r.Verdict != oracle.Confirmed || !r.Reportable ||
			r.Classification != ClassificationCrossAccountBOLA ||
			r.AnonymousVerdict != oracle.NotConfirmed ||
			r.CrossAccountVerdict != oracle.Confirmed ||
			strings.HasPrefix(string(r.Class), "unauthenticated_") {
			t.Errorf("%s: want CONFIRMED cross-account BOLA, got %+v", r.Path, r)
		}
	}
}

// Anonymous allowed but authenticated non-owner refused:
// still a reportable unauthenticated disclosure even
// though the BOLA leg is defended.
func TestProbeAnonymousOnlyStillReportable(t *testing.T) {
	for _, r := range runProbeFake(t, &fakeDVGA{defendAuthNonOwner: true}, nil) {
		if r.Verdict != oracle.Confirmed || !r.Reportable ||
			r.Classification != ClassificationUnauthenticatedDisclosure ||
			r.CrossAccountVerdict != oracle.NotConfirmed ||
			r.AnonymousVerdict != oracle.Confirmed {
			t.Errorf("%s: want CONFIRMED unauthenticated-only, got %+v", r.Path, r)
		}
	}
}

// Anonymous leg unjudgeable (500s) beside a confirmed
// cross-account leg: dirty control downgrades to
// candidate — the BOLA label needs a clean anon leg.
func TestProbeAnonymousInconclusiveDowngrades(t *testing.T) {
	for _, r := range runProbeFake(t, &fakeDVGA{anonStatus: 500}, nil) {
		if r.Verdict != oracle.Inconclusive || r.Reportable || r.Class != "" ||
			r.Classification != ClassificationCandidate ||
			r.CrossAccountVerdict != oracle.Confirmed ||
			r.AnonymousVerdict != oracle.Inconclusive {
			t.Errorf("%s: want INCONCLUSIVE candidate, got %+v", r.Path, r)
		}
	}
}

func TestProbeDefendedBothLegsLabelled(t *testing.T) {
	for _, r := range runProbeFake(t, &fakeDVGA{defended: true}, nil) {
		if r.Classification != ClassificationDefended ||
			r.AnonymousVerdict != oracle.NotConfirmed ||
			r.CrossAccountVerdict != oracle.NotConfirmed {
			t.Errorf("%s: want defended both legs, got %+v", r.Path, r)
		}
	}
}

func TestResultJSONCarriesLegs(t *testing.T) {
	raw, err := json.Marshal(Result{
		Path: "paste(id) read", Verdict: oracle.Confirmed,
		CrossAccountVerdict: oracle.Confirmed,
		AnonymousVerdict:    oracle.Confirmed,
		Classification:      ClassificationUnauthenticatedDisclosure,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"cross_account_verdict"`, `"anonymous_verdict"`,
		`"classification":"unauthenticated_disclosure"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("JSON %s lacks %s", raw, want)
		}
	}
}

func preflightConfig() Config {
	return Config{
		Endpoint:  "http://127.0.0.1:5013/graphql",
		Owner:     Identity{Label: "alice", Headers: map[string]string{"X-Lab-User": "alice"}},
		As:        Identity{Label: "bob", Headers: map[string]string{"X-Lab-User": "bob"}},
		Marker:    "b0la-canary-" + "0123456789abcdef" + "0123456789abcdef",
		Preflight: fullPreflight(),
	}
}

func TestValidatePreflightReady(t *testing.T) {
	rep := ValidatePreflight(preflightConfig())
	if !rep.Ready || len(rep.Missing) != 0 {
		t.Fatalf("want ready, got %+v", rep)
	}
	if len(rep.Items) < 10 {
		t.Errorf("checklist too thin: %d items", len(rep.Items))
	}
	for _, item := range rep.Items {
		if !item.OK || item.ID == "" || item.Detail == "" {
			t.Errorf("bad item %+v", item)
		}
	}
}

func TestValidatePreflightMissingAttestations(t *testing.T) {
	cfg := preflightConfig()
	cfg.Preflight = Preflight{WritesInScope: true}
	rep := ValidatePreflight(cfg)
	if rep.Ready {
		t.Fatal("missing attestations must not be ready")
	}
	for _, want := range []string{"authorised_lab", "operator_started_loopback",
		"disposable_accounts", "cleanup_accepted"} {
		found := false
		for _, m := range rep.Missing {
			if m == want {
				found = true
			}
		}
		if !found {
			t.Errorf("Missing %v lacks %q", rep.Missing, want)
		}
	}
	for _, m := range rep.Missing {
		if m == "writes_in_scope" {
			t.Error("writes_in_scope was attested but listed missing")
		}
	}
}

func TestValidatePreflightConfigProblems(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		wantID string
	}{
		{"non-loopback", func(c *Config) { c.Endpoint = "http://203.0.113.10:5013/graphql" }, "endpoint_loopback_or_allowlisted"},
		{"userinfo", func(c *Config) { c.Endpoint = "http://u:p@127.0.0.1:5013/graphql" }, "endpoint_well_formed"},
		{"bad marker", func(c *Config) { c.Marker = "nope" }, "marker_well_formed"},
		{"same auth", func(c *Config) { c.As.Headers = c.Owner.Headers }, "identities_distinct_auth"},
		{"same label", func(c *Config) { c.As.Label = "Alice" }, "identities_distinct_named"},
		{"empty auth", func(c *Config) { c.As.Headers = nil }, "identities_distinct_auth"},
		{"anonymous label reserved", func(c *Config) { c.As.Label = "Anonymous" }, "anonymous_label_reserved"},
	}
	for _, tc := range cases {
		cfg := preflightConfig()
		tc.mutate(&cfg)
		rep := ValidatePreflight(cfg)
		if rep.Ready {
			t.Errorf("%s: must not be ready", tc.name)
		}
		found := false
		for _, m := range rep.Missing {
			if m == tc.wantID {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: Missing %v lacks %q", tc.name, rep.Missing, tc.wantID)
		}
	}
	// Allowlisted non-loopback passes the scope item
	// (operator override, e.g. docker bridge) but is
	// flagged in the detail.
	cfg := preflightConfig()
	cfg.Endpoint = "http://172.17.0.2:5013/graphql"
	cfg.AllowHosts = []string{"172.17.0.2"}
	rep := ValidatePreflight(cfg)
	if !rep.Ready {
		t.Fatalf("allowlisted host should be ready: %+v", rep)
	}
	for _, item := range rep.Items {
		if item.ID == "endpoint_loopback_or_allowlisted" &&
			!strings.Contains(item.Detail, "allowlist") {
			t.Errorf("allowlist override must be flagged: %+v", item)
		}
	}
}

// RequirePreflight refuses before any traffic; a full
// preflight lets the run proceed.
func TestRunRequirePreflightGate(t *testing.T) {
	fake := &fakeDVGA{defended: true, pastes: map[int]*fakePaste{}}
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fake.handler(w, r)
	}))
	defer srv.Close()
	cfg := preflightConfig()
	cfg.Endpoint = srv.URL + "/graphql"
	cfg.RequirePreflight = true
	cfg.Preflight = Preflight{}
	if _, err := Run(context.Background(), cfg); err == nil ||
		!strings.Contains(err.Error(), "preflight") ||
		!strings.Contains(err.Error(), "authorised_lab") {
		t.Fatalf("incomplete preflight should refuse naming missing items, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("preflight refusal sent %d requests; want 0", hits.Load())
	}
	cfg.Preflight = fullPreflight()
	results, err := Run(context.Background(), cfg)
	if err != nil || len(results) != 5 {
		t.Fatalf("full preflight run: results=%v err=%v", results, err)
	}
	if hits.Load() == 0 {
		t.Fatal("full preflight run sent no traffic")
	}
}

func TestRunAnonymousLabelReserved(t *testing.T) {
	cfg := preflightConfig()
	cfg.As.Label = "anonymous"
	if _, err := Run(context.Background(), cfg); err == nil ||
		!strings.Contains(err.Error(), "anonymous") {
		t.Errorf("reserved anonymous label should refuse, got %v", err)
	}
}
