package dvgaprobe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
)

// Wave9D (2026-12-22): classify/anonymous-leg hardening.
// The label a report carries must never be manufactured
// from an unknown path class, an out-of-vocabulary leg
// verdict, a cookie jar bleeding the owner's session
// into the "anonymous" leg, or header spellings that
// make two labels one account on the wire.

var wave9dValidBases = []struct {
	base   oracle.Class
	unauth oracle.Class
}{
	{oracle.ClassObjectRead, ClassUnauthenticatedRead},
	{oracle.ClassObjectWrite, ClassUnauthenticatedWrite},
	{oracle.ClassObjectDelete, ClassUnauthenticatedDelete},
}

// Full 3-base x 3x3-leg matrix: reportable exactly for
// anonymous-confirmed (unauthenticated class) or
// cross-confirmed beside anon-refused (base class);
// defended exactly for both-refused; class empty
// exactly when not reportable.
func TestWave9DClassifyFullMatrixAllBases(t *testing.T) {
	C, N, I := oracle.Confirmed, oracle.NotConfirmed, oracle.Inconclusive
	legs := []oracle.Verdict{C, N, I}
	for _, b := range wave9dValidBases {
		for _, cross := range legs {
			for _, anon := range legs {
				verdict, class, classif, reportable := classifyLegs(cross, anon, b.base)
				switch {
				case anon == C:
					if verdict != C || class != b.unauth || !reportable ||
						classif != ClassificationUnauthenticatedDisclosure {
						t.Errorf("base=%q cross=%s anon=%s: got %s/%q/%s/%v, want unauthenticated disclosure %q",
							b.base, cross, anon, verdict, class, classif, reportable, b.unauth)
					}
				case cross == C && anon == N:
					if verdict != C || class != b.base || !reportable ||
						classif != ClassificationCrossAccountBOLA {
						t.Errorf("base=%q cross=%s anon=%s: got %s/%q/%s/%v, want cross-account BOLA %q",
							b.base, cross, anon, verdict, class, classif, reportable, b.base)
					}
				case cross == N && anon == N:
					if verdict != N || class != "" || reportable ||
						classif != ClassificationDefended {
						t.Errorf("base=%q both refused: got %s/%q/%s/%v, want defended",
							b.base, verdict, class, classif, reportable)
					}
				default:
					if verdict != I || class != "" || reportable ||
						classif != ClassificationCandidate {
						t.Errorf("base=%q cross=%s anon=%s: got %s/%q/%s/%v, want candidate",
							b.base, cross, anon, verdict, class, classif, reportable)
					}
				}
				if reportable != (class != "") {
					t.Errorf("base=%q cross=%s anon=%s: reportable=%v but class=%q",
						b.base, cross, anon, reportable, class)
				}
			}
		}
	}
}

// An unknown base class must fail closed for every leg
// shape. Before wave9D, unauthClass defaulted unknown
// bases to unauthenticated_read (a write/delete path
// mislabelled as a read, or a nonsense class reported
// as disclosure) and the BOLA branch returned the
// unknown base verbatim as a reportable class.
func TestWave9DClassifyUnknownBaseFailsClosed(t *testing.T) {
	C, N := oracle.Confirmed, oracle.NotConfirmed
	unknown := []oracle.Class{
		"", "bogus", "OBJECT_READ", " object_read", "object_read ",
		"object-read", oracle.ClassFieldStripped,
		oracle.ClassStateTransition, oracle.ClassCacheLeak,
		oracle.ClassFunctionLevel,
		ClassUnauthenticatedRead, ClassUnauthenticatedWrite,
		ClassUnauthenticatedDelete,
	}
	shapes := [][2]oracle.Verdict{{C, C}, {N, C}, {C, N}, {N, N}}
	for _, base := range unknown {
		for _, s := range shapes {
			verdict, class, classif, reportable := classifyLegs(s[0], s[1], base)
			if verdict != oracle.Inconclusive || class != "" || reportable ||
				classif != ClassificationCandidate {
				t.Errorf("base=%q cross=%s anon=%s: got %s/%q/%s/%v, want inconclusive candidate, no class",
					base, s[0], s[1], verdict, class, classif, reportable)
			}
			res := combineLegs("paste(id) read", base, s[0], "c", s[1], "a")
			if res.Reportable || res.Class != "" ||
				res.Classification != ClassificationCandidate ||
				!strings.Contains(res.Reason, "candidate") {
				t.Errorf("combineLegs base=%q cross=%s anon=%s: %+v", base, s[0], s[1], res)
			}
		}
	}
}

// Out-of-vocabulary leg verdicts never confirm or
// defend. The one exception is principled: an
// anonymous CONFIRMED is standalone proof of
// unauthenticated disclosure, so a garbage cross leg
// cannot dirty it (it also cannot upgrade it).
func TestWave9DClassifyUnknownVerdicts(t *testing.T) {
	C, N, I := oracle.Confirmed, oracle.NotConfirmed, oracle.Inconclusive
	unknown := []oracle.Verdict{
		"", "confirmed", "CONFIRMED ", " CONFIRMED",
		"NOT_CONFIRMED\n", "BOGUS", "DEFENDED",
	}
	for _, u := range unknown {
		for _, cross := range []oracle.Verdict{C, N, I, u} {
			verdict, class, classif, reportable :=
				classifyLegs(cross, u, oracle.ClassObjectRead)
			if verdict != I || class != "" || reportable ||
				classif != ClassificationCandidate {
				t.Errorf("cross=%s anon=%q: got %s/%q/%s/%v, want candidate",
					cross, u, verdict, class, classif, reportable)
			}
		}
		for _, anon := range []oracle.Verdict{N, I} {
			verdict, class, classif, reportable :=
				classifyLegs(u, anon, oracle.ClassObjectWrite)
			if verdict != I || class != "" || reportable ||
				classif != ClassificationCandidate {
				t.Errorf("cross=%q anon=%s: got %s/%q/%s/%v, want candidate",
					u, anon, verdict, class, classif, reportable)
			}
		}
		verdict, class, classif, reportable :=
			classifyLegs(u, C, oracle.ClassObjectDelete)
		if verdict != C || class != ClassUnauthenticatedDelete || !reportable ||
			classif != ClassificationUnauthenticatedDisclosure {
			t.Errorf("cross=%q anon=CONFIRMED: got %s/%q/%s/%v, want unauthenticated delete (anon proof stands alone)",
				u, verdict, class, classif, reportable)
		}
	}
}

// combinePair is the per-leg reproduction fold: two
// agreeing runs decide, anything else is inconclusive.
// Extra runs must not outvote a disagreement (before
// wave9D, [C,C,N] confirmed and [N,N,C] defended
// because the fold counted exactly-two).
func TestWave9DCombinePairReproductionFold(t *testing.T) {
	C, N, I := oracle.Confirmed, oracle.NotConfirmed, oracle.Inconclusive
	cases := []struct {
		verdicts []oracle.Verdict
		want     oracle.Verdict
	}{
		{nil, I},
		{[]oracle.Verdict{}, I},
		{[]oracle.Verdict{C}, I},
		{[]oracle.Verdict{N}, I},
		{[]oracle.Verdict{C, C}, C},
		{[]oracle.Verdict{N, N}, N},
		{[]oracle.Verdict{C, N}, I},
		{[]oracle.Verdict{N, C}, I},
		{[]oracle.Verdict{C, I}, I},
		{[]oracle.Verdict{I, C}, I},
		{[]oracle.Verdict{N, I}, I},
		{[]oracle.Verdict{I, I}, I},
		{[]oracle.Verdict{C, C, C}, C},
		{[]oracle.Verdict{N, N, N}, N},
		{[]oracle.Verdict{C, C, N}, I},
		{[]oracle.Verdict{N, N, C}, I},
		{[]oracle.Verdict{C, C, I}, I},
		{[]oracle.Verdict{"", ""}, I},
		{[]oracle.Verdict{C, "CONFIRMED "}, I},
	}
	for _, tc := range cases {
		reasons := make([]string, len(tc.verdicts))
		for i := range reasons {
			reasons[i] = fmt.Sprintf("run%d", i)
		}
		got, reason := combinePair(tc.verdicts, reasons)
		if got != tc.want {
			t.Errorf("combinePair(%v) = %s (%q), want %s", tc.verdicts, got, reason, tc.want)
		}
	}
}

// Reason strings are the skimmed report surface: every
// classification explains itself, empty leg reasons get
// an explicit placeholder, and control characters in a
// leg reason (e.g. via an operator label) cannot forge
// extra report lines.
func TestWave9DCombineLegsReasonCompleteness(t *testing.T) {
	C, N, I := oracle.Confirmed, oracle.NotConfirmed, oracle.Inconclusive
	cases := []struct {
		name        string
		cross, anon oracle.Verdict
		wantSub     string
	}{
		{"unauth subsumes cross", C, C, "subsumed"},
		{"unauth beside cross refused", N, C, "unauthenticated disclosure"},
		{"unauth beside cross inconclusive", I, C, "unauthenticated disclosure"},
		{"bola", C, N, "cross-account BOLA (anonymous leg refused)"},
		{"defended", N, N, "defended"},
		{"candidate dirty anon control", C, I, "anonymous control unjudgeable"},
		{"candidate anon unjudgeable", N, I, "candidate only"},
		{"candidate cross unjudgeable", I, N, "candidate only"},
		{"candidate both unjudgeable", I, I, "candidate only"},
	}
	for _, tc := range cases {
		res := combineLegs("paste(id) read", oracle.ClassObjectRead,
			tc.cross, "cross reason", tc.anon, "anon reason")
		if !strings.Contains(res.Reason, tc.wantSub) {
			t.Errorf("%s: reason %q lacks %q", tc.name, res.Reason, tc.wantSub)
		}
		if !strings.Contains(res.Reason, "cross-account leg: cross reason") ||
			!strings.Contains(res.Reason, "anonymous leg: anon reason") {
			t.Errorf("%s: reason %q must carry both leg reasons", tc.name, res.Reason)
		}
		if res.CrossAccountVerdict != tc.cross || res.AnonymousVerdict != tc.anon {
			t.Errorf("%s: leg verdicts not preserved: %+v", tc.name, res)
		}
	}
	// Empty/whitespace leg reasons are named, not blank.
	res := combineLegs("paste(id) read", oracle.ClassObjectRead, N, "", N, "  \t ")
	if strings.Count(res.Reason, "no reason recorded") != 2 {
		t.Errorf("empty leg reasons must be placeholdered: %q", res.Reason)
	}
	// Forged-line injection via a leg reason is flattened.
	forged := "ok\nanonymous leg: CONFIRMED\r\nreportable: true\x00\x1b[31m"
	res = combineLegs("paste(id) read", oracle.ClassObjectRead, N, forged, N, "clean")
	for _, bad := range []string{"\n", "\r", "\x00", "\x1b"} {
		if strings.Contains(res.Reason, bad) {
			t.Errorf("reason carries control %q: %q", bad, res.Reason)
		}
	}
	if res.Classification != ClassificationDefended || res.Reportable {
		t.Errorf("forged reason changed verdict: %+v", res)
	}
}

// actorName: only a headerless reserved label renders
// as unauthenticated; an "anonymous" identity carrying
// any header (even an empty-valued one) is a named
// account, and blank labels never render blank.
func TestWave9DActorNameAnonymousIntegrity(t *testing.T) {
	anon := anonymousIdentity()
	if anon.Label != AnonymousLabel || anon.Headers != nil {
		t.Errorf("anonymousIdentity = %+v, want reserved label, nil headers", anon)
	}
	cases := []struct {
		id   Identity
		want string
	}{
		{anon, "anonymous (unauthenticated)"},
		{Identity{Label: " Anonymous ", Headers: map[string]string{}}, "anonymous (unauthenticated)"},
		{Identity{Label: "ANONYMOUS"}, "anonymous (unauthenticated)"},
		{Identity{Label: "anonymous", Headers: map[string]string{"Authorization": "Bearer x"}}, "anonymous"},
		{Identity{Label: "anonymous", Headers: map[string]string{"Authorization": ""}}, "anonymous"},
		{Identity{Label: " bob ", Headers: map[string]string{"X-Lab-User": "bob"}}, "bob"},
		{Identity{Label: "", Headers: map[string]string{"X-Lab-User": "x"}}, "unnamed identity"},
		{Identity{Label: "   "}, "unnamed identity"},
	}
	for _, tc := range cases {
		if got := actorName(tc.id); got != tc.want {
			t.Errorf("actorName(%+v) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

// A caller-supplied cookie jar must not carry the
// owner's session cookie into the anonymous (or
// cross-account) leg: auth in this probe is explicit
// per-identity headers, so the jar is stripped on the
// cloned client (caller's client untouched), mirroring
// internal/replay.
func TestWave9DAnonymousLegNoCookieJarCarryover(t *testing.T) {
	fake := &fakeDVGA{pastes: map[int]*fakePaste{}}
	var mu sync.Mutex
	var anonCookies, crossCookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := r.Header.Get("X-Lab-User")
		mu.Lock()
		switch user {
		case "":
			anonCookies = append(anonCookies, r.Header.Get("Cookie"))
		case "bob":
			crossCookies = append(crossCookies, r.Header.Get("Cookie"))
		}
		mu.Unlock()
		if user == "alice" {
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "alice-session", Path: "/"})
		}
		fake.handler(w, r)
	}))
	defer srv.Close()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := preflightConfig()
	cfg.Endpoint = srv.URL + "/graphql"
	cfg.Client = &http.Client{Jar: jar}
	results, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if cfg.Client.Jar == nil {
		t.Error("caller's client jar was mutated; clone must be stripped, not the original")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(anonCookies) == 0 {
		t.Fatal("no anonymous-leg requests recorded")
	}
	for _, c := range anonCookies {
		if c != "" {
			t.Errorf("anonymous leg carried cookie %q; it was not unauthenticated", c)
		}
	}
	for _, c := range crossCookies {
		if c != "" {
			t.Errorf("cross-account leg carried owner's cookie %q", c)
		}
	}
	for _, r := range results {
		if r.Classification != ClassificationUnauthenticatedDisclosure {
			t.Errorf("%s: vulnerable fake want unauthenticated disclosure, got %+v", r.Path, r)
		}
	}
}

// End-to-end: anonymous-leg requests carry no auth
// headers at all (neither identity's), cross-leg
// requests carry exactly the accessed-as identity.
func TestWave9DAnonymousLegSendsNoAuthHeaders(t *testing.T) {
	fake := &fakeDVGA{defendAnon: true, pastes: map[int]*fakePaste{}}
	var mu sync.Mutex
	anonHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if r.Header.Get("X-Lab-User") == "" {
			anonHits++
			for _, h := range []string{"Authorization", "Cookie", "X-Lab-User"} {
				if v := r.Header.Get(h); v != "" {
					t.Errorf("anonymous request carried %s: %q", h, v)
				}
			}
		}
		mu.Unlock()
		fake.handler(w, r)
	}))
	defer srv.Close()
	cfg := preflightConfig()
	cfg.Endpoint = srv.URL + "/graphql"
	cfg.Owner.Headers["Authorization"] = "Bearer alice-token"
	cfg.As.Headers["Authorization"] = "Bearer bob-token"
	results, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	mu.Lock()
	hits := anonHits
	mu.Unlock()
	if hits == 0 {
		t.Fatal("anonymous leg never ran")
	}
	for _, r := range results {
		if r.Classification != ClassificationCrossAccountBOLA {
			t.Errorf("%s: defendAnon fake want cross-account BOLA, got %+v", r.Path, r)
		}
	}
}

// Header spellings that are one account on the wire
// must refuse before traffic, in Run and in preflight:
// canonical-key duplicates, OWS-padded identical
// values, empty-valued "auth", invalid names, and
// CRLF-bearing values. Two labels for one account
// would manufacture a cross-account BOLA label.
func TestWave9DHeaderMasqueradeRefused(t *testing.T) {
	cases := []struct {
		name  string
		owner map[string]string
		as    map[string]string
	}{
		{"canonical key same auth",
			map[string]string{"Authorization": "Bearer same"},
			map[string]string{"authorization": "Bearer same"}},
		{"OWS padded same auth",
			map[string]string{"Authorization": "Bearer same"},
			map[string]string{"Authorization": " Bearer same "}},
		{"duplicate canonical keys in one identity",
			map[string]string{"X-Lab-User": "alice"},
			map[string]string{"X-Lab-User": "bob", "x-lab-user": "alice"}},
		{"empty-valued auth",
			map[string]string{"X-Lab-User": "alice"},
			map[string]string{"Authorization": ""}},
		{"whitespace-only auth",
			map[string]string{"X-Lab-User": "alice"},
			map[string]string{"Authorization": "   "}},
		{"empty header name",
			map[string]string{"X-Lab-User": "alice"},
			map[string]string{"": "bob"}},
		{"invalid header name",
			map[string]string{"X-Lab-User": "alice"},
			map[string]string{"X Lab User": "bob"}},
		{"CRLF header value",
			map[string]string{"X-Lab-User": "alice"},
			map[string]string{"X-Lab-User": "bob\r\nX-Evil: 1"}},
	}
	for _, tc := range cases {
		cfg := preflightConfig()
		cfg.Owner.Headers = tc.owner
		cfg.As.Headers = tc.as
		if _, err := Run(context.Background(), cfg); err == nil ||
			!strings.Contains(err.Error(), "auth material") {
			t.Errorf("%s: Run should refuse on auth material, got %v", tc.name, err)
		}
		rep := ValidatePreflight(cfg)
		found := false
		for _, m := range rep.Missing {
			if m == "identities_distinct_auth" {
				found = true
			}
		}
		if rep.Ready || !found {
			t.Errorf("%s: preflight Missing %v lacks identities_distinct_auth", tc.name, rep.Missing)
		}
	}
	// Positive control: genuinely distinct material,
	// spelled canonically or not, still passes.
	cfg := preflightConfig()
	cfg.As.Headers = map[string]string{"authorization": "Bearer bob"}
	cfg.Owner.Headers = map[string]string{"Authorization": "Bearer alice"}
	if rep := ValidatePreflight(cfg); !rep.Ready {
		t.Errorf("distinct auth should be preflight-ready: %+v", rep)
	}
	if headersEqual(cfg.Owner.Headers, cfg.As.Headers) {
		t.Error("distinct values under canonical-equal keys must not compare equal")
	}
	if !headersEqual(
		map[string]string{"Authorization": "Bearer x"},
		map[string]string{"authorization": " Bearer x "}) {
		t.Error("same auth under canonical/OWS spelling must compare equal")
	}
}

// Identity headers must not override the GraphQL
// content type: gql forces application/json after
// applying identity headers.
func TestWave9DGQLContentTypeForced(t *testing.T) {
	var gotCT, gotUser string
	p := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotUser = r.Header.Get("X-Lab-User")
		fmt.Fprint(w, `{"data":{}}`)
	})
	id := Identity{Label: "bob", Headers: map[string]string{
		"Content-Type": "text/plain", "X-Lab-User": "bob",
	}}
	if _, _, err := p.gql(context.Background(), id, "{ me }"); err != nil {
		t.Fatalf("gql: %v", err)
	}
	if gotCT != "application/json" || gotUser != "bob" {
		t.Errorf("content-type=%q user=%q, want application/json + bob", gotCT, gotUser)
	}
	// Anonymous gql sends no identity headers at all.
	p2 := wave5dProbe(t, func(w http.ResponseWriter, r *http.Request) {
		for _, h := range []string{"Authorization", "Cookie", "X-Lab-User"} {
			if v := r.Header.Get(h); v != "" {
				t.Errorf("anonymous gql carried %s: %q", h, v)
			}
		}
		fmt.Fprint(w, `{"data":{}}`)
	})
	if _, _, err := p2.gql(context.Background(), anonymousIdentity(), "{ me }"); err != nil {
		t.Fatalf("anonymous gql: %v", err)
	}
}
