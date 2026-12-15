package csrfguard

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hdr(name string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Present: true}
}

func setCookie(flags ...models.CookieFlags) models.HeaderRecord {
	return models.HeaderRecord{Name: "set-cookie", Present: true, Cookies: flags}
}

func session(sameSite string, secure bool) models.CookieFlags {
	return models.CookieFlags{SessionLike: true, SameSite: sameSite, Secure: secure, HTTPOnly: true}
}

// cookiePost is a served cookie-authenticated POST with
// exactly the extra request headers named.
func cookiePost(identity, url string, status int, extra ...string) models.Exchange {
	req := []models.HeaderRecord{hdr("cookie")}
	for _, name := range extra {
		req = append(req, hdr(name))
	}
	return models.Exchange{
		IdentityLabel: identity, Method: "POST", URL: url, Status: status,
		RequestHeaders: req, ResponseHeaders: []models.HeaderRecord{},
	}
}

func byVerdict(entries []Entry, verdict string) []Entry {
	var out []Entry
	for _, e := range entries {
		if e.Verdict == verdict {
			out = append(out, e)
		}
	}
	return out
}

func TestNoDefenceObservedLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
		cookiePost("bob", "https://api.example.test/v1/transfer", 201),
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
	})
	if len(entries) != 1 {
		t.Fatalf("entries=%+v", entries)
	}
	e := entries[0]
	if e.Verdict != VerdictNoDefence || !e.Loud || e.Method != "POST" ||
		e.Template != "/v1/transfer" || e.Hits != 3 {
		t.Fatalf("entry wrong: %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 201}) {
		t.Fatalf("identities/statuses wrong: %+v", e)
	}
	if len(e.Defences) != 0 || len(e.WeakShapes) != 0 {
		t.Fatalf("no defence may be recorded: %+v", e)
	}
	if !strings.Contains(e.Detail(), "no Origin/Referer") ||
		!strings.Contains(e.Detail(), "3 hit(s)") {
		t.Fatalf("detail wrong: %s", e.Detail())
	}
}

func TestEachRequestDefenceSuppressesLoud(t *testing.T) {
	cases := []struct {
		header  string
		defence string
	}{
		{"origin", DefenceOrigin},
		{"referer", DefenceReferer},
		{"x-csrf-token", DefenceTokenHeader},
		{"x-xsrf-token", DefenceTokenHeader},
		{"csrf-token", DefenceTokenHeader},
		{"x-csrf", DefenceTokenHeader},
		{"x-requested-with", DefenceTokenHeader},
		{"x-api-version", DefenceCustomHeader},
		{"x-trace-id", DefenceCustomHeader},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, tc.header),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictDefence || entries[0].Loud {
			t.Fatalf("%s: entries=%+v", tc.header, entries)
		}
		if !reflect.DeepEqual(entries[0].Defences, []string{tc.defence}) {
			t.Fatalf("%s: defences=%v want [%s]", tc.header, entries[0].Defences, tc.defence)
		}
	}
}

func TestTokenHeaderNotAlsoCustomAndDefencesSortedUnion(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200, "x-csrf-token"),
		cookiePost("alice", "https://api.example.test/v1/transfer", 200, "referer", "x-custom-thing", "origin"),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	want := []string{DefenceCustomHeader, DefenceOrigin, DefenceReferer, DefenceTokenHeader}
	if !reflect.DeepEqual(entries[0].Defences, want) {
		t.Fatalf("defences=%v want %v", entries[0].Defences, want)
	}
	if !strings.Contains(entries[0].Detail(), "custom-header, origin, referer, token-header") {
		t.Fatalf("detail wrong: %s", entries[0].Detail())
	}
}

func TestSameSiteDefenceFromTemplateResponses(t *testing.T) {
	for _, sameSite := range []string{"lax", "strict"} {
		// Set on the POST response itself.
		post := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
		post.ResponseHeaders = []models.HeaderRecord{setCookie(session(sameSite, true))}
		entries := Analyze([]models.Exchange{post})
		if len(entries) != 1 || entries[0].Verdict != VerdictDefence ||
			!reflect.DeepEqual(entries[0].Defences, []string{DefenceSameSite}) {
			t.Fatalf("%s on POST response: %+v", sameSite, entries)
		}
		// Set on a GET of the same template: still governs.
		get := models.Exchange{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://api.example.test/v1/transfer", Status: 200,
			RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
			ResponseHeaders: []models.HeaderRecord{setCookie(session(sameSite, true))},
		}
		entries = Analyze([]models.Exchange{get,
			cookiePost("alice", "https://api.example.test/v1/transfer", 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictDefence {
			t.Fatalf("%s on GET response: %+v", sameSite, entries)
		}
		// Set on a different template: does not suppress.
		other := get
		other.URL = "https://api.example.test/v1/login"
		entries = Analyze([]models.Exchange{other,
			cookiePost("alice", "https://api.example.test/v1/transfer", 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictNoDefence {
			t.Fatalf("%s on other template must not suppress: %+v", sameSite, entries)
		}
	}
}

func TestBearerAndAnonymousSkippedCookiePlusBearerJudged(t *testing.T) {
	bearer := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://api.example.test/v1/transfer", Status: 200,
		RequestHeaders:  []models.HeaderRecord{hdr("authorization"), hdr("content-type")},
		ResponseHeaders: []models.HeaderRecord{},
	}
	anon := bearer
	anon.RequestHeaders = []models.HeaderRecord{hdr("content-type")}
	emptyCaptured := bearer
	emptyCaptured.RequestHeaders = []models.HeaderRecord{}
	if entries := Analyze([]models.Exchange{bearer, anon, emptyCaptured}); len(entries) != 0 {
		t.Fatalf("bearer/anon/captured-empty must be skipped: %+v", entries)
	}
	// Cookie alongside Authorization: the cookie is ambient,
	// so the request is judged.
	both := cookiePost("alice", "https://api.example.test/v1/transfer", 200, "authorization")
	entries := Analyze([]models.Exchange{both})
	if len(entries) != 1 || entries[0].Verdict != VerdictNoDefence {
		t.Fatalf("cookie+bearer must be judged: %+v", entries)
	}
}

func TestSafeMethodsAndRefusedSkipped(t *testing.T) {
	var exchanges []models.Exchange
	for _, method := range []string{"GET", "HEAD", "OPTIONS"} {
		e := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
		e.Method = method
		exchanges = append(exchanges, e)
	}
	for _, status := range []int{301, 400, 401, 403, 404, 500} {
		exchanges = append(exchanges,
			cookiePost("alice", "https://api.example.test/v1/transfer", status))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("safe methods and refusals must not flag: %+v", entries)
	}
	// Every state-changing method, served, flags; 204 counts.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		e := cookiePost("alice", "https://api.example.test/v1/transfer", 204)
		e.Method = method
		entries := Analyze([]models.Exchange{e})
		if len(entries) != 1 || entries[0].Method != method ||
			entries[0].Verdict != VerdictNoDefence {
			t.Fatalf("%s: %+v", method, entries)
		}
	}
}

func TestNilHeadersUnjudgeable(t *testing.T) {
	mk := func(identity, method, url string, status int) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: method,
			URL: url, Status: status} // headers nil: not captured
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "POST", "https://api.example.test/v1/transfer", 200),
		mk("bob", "POST", "https://api.example.test/v1/transfer", 201),
		mk("alice", "DELETE", "https://api.example.test/v1/transfer", 200),
		mk("alice", "GET", "https://api.example.test/v1/transfer", 200),  // safe: skipped
		mk("alice", "POST", "https://api.example.test/v1/transfer", 403), // refused: skipped
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictUnjudgeable || e.Loud || len(e.Defences) != 0 {
			t.Fatalf("unjudgeable entry wrong: %+v", e)
		}
	}
	// Sorted by template then method: DELETE before POST.
	if entries[0].Method != "DELETE" || entries[1].Method != "POST" ||
		entries[1].Hits != 2 {
		t.Fatalf("aggregation/sort wrong: %+v", entries)
	}
	if !strings.Contains(entries[1].Detail(), "not captured") {
		t.Fatalf("detail wrong: %s", entries[1].Detail())
	}
}

func TestMixedDefendedAndUndefendedBothEntries(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
		cookiePost("alice", "https://api.example.test/v1/transfer", 200, "origin"),
		cookiePost("bob", "https://api.example.test/v1/transfer", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	// Loud first.
	if entries[0].Verdict != VerdictNoDefence || entries[0].Hits != 2 ||
		entries[1].Verdict != VerdictDefence || entries[1].Hits != 1 {
		t.Fatalf("mixed split wrong: %+v", entries)
	}
}

func TestWeakCookieShapes(t *testing.T) {
	withCookie := func(flags models.CookieFlags, extra ...string) []Entry {
		post := cookiePost("alice", "https://api.example.test/v1/transfer", 200, extra...)
		post.ResponseHeaders = []models.HeaderRecord{setCookie(flags)}
		return Analyze([]models.Exchange{post})
	}
	// SameSite=None without Secure: weak, and no defence.
	entries := withCookie(session("none", false))
	weak := byVerdict(entries, VerdictWeakCookie)
	if len(weak) != 1 || !weak[0].Loud ||
		!reflect.DeepEqual(weak[0].WeakShapes, []string{WeakNoneWithoutSecure}) {
		t.Fatalf("none without secure: %+v", entries)
	}
	if len(byVerdict(entries, VerdictNoDefence)) != 1 {
		t.Fatalf("none without secure is not a defence: %+v", entries)
	}
	if !strings.Contains(weak[0].Detail(), "SameSite=None without Secure") ||
		!strings.Contains(weak[0].Detail(), "defences observed: none") {
		t.Fatalf("weak detail wrong: %s", weak[0].Detail())
	}
	// Invalid SameSite: weak with or without Secure.
	for _, secure := range []bool{false, true} {
		entries = withCookie(session("invalid", secure))
		weak = byVerdict(entries, VerdictWeakCookie)
		if len(weak) != 1 ||
			!reflect.DeepEqual(weak[0].WeakShapes, []string{WeakInvalid}) {
			t.Fatalf("invalid secure=%v: %+v", secure, entries)
		}
	}
	// SameSite=None WITH Secure: deliberate cross-site —
	// not weak, but not a defence either.
	entries = withCookie(session("none", true))
	if len(byVerdict(entries, VerdictWeakCookie)) != 0 ||
		len(byVerdict(entries, VerdictNoDefence)) != 1 {
		t.Fatalf("none with secure: %+v", entries)
	}
	// Absent SameSite: neither weak nor defence (browser
	// default is Lax; headerpolicy owns the missing flag).
	entries = withCookie(session("", true))
	if len(byVerdict(entries, VerdictWeakCookie)) != 0 ||
		len(byVerdict(entries, VerdictNoDefence)) != 1 {
		t.Fatalf("absent samesite: %+v", entries)
	}
	// Non-session-like weak cookie: ignored entirely.
	entries = withCookie(models.CookieFlags{SessionLike: false, SameSite: "none"})
	if len(byVerdict(entries, VerdictWeakCookie)) != 0 {
		t.Fatalf("non-session cookie must be ignored: %+v", entries)
	}
	// Weak cookie but a request defence present: weak still
	// fires, defence entry instead of no-defence, and the
	// weak entry carries the observed defence as context.
	entries = withCookie(session("none", false), "origin")
	weak = byVerdict(entries, VerdictWeakCookie)
	if len(weak) != 1 || !reflect.DeepEqual(weak[0].Defences, []string{DefenceOrigin}) ||
		len(byVerdict(entries, VerdictDefence)) != 1 ||
		len(byVerdict(entries, VerdictNoDefence)) != 0 {
		t.Fatalf("weak with origin: %+v", entries)
	}
}

func TestWeakCookieScoping(t *testing.T) {
	weakGet := models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://api.example.test/v1/transfer", Status: 200,
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session("invalid", true))},
	}
	// No cookie-authenticated state-changing request on the
	// template: no weak verdict (headerpolicy's territory).
	if entries := Analyze([]models.Exchange{weakGet}); len(entries) != 0 {
		t.Fatalf("weak cookie alone must not flag here: %+v", entries)
	}
	bearer := models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL: "https://api.example.test/v1/transfer", Status: 200,
		RequestHeaders:  []models.HeaderRecord{hdr("authorization")},
		ResponseHeaders: []models.HeaderRecord{},
	}
	if entries := Analyze([]models.Exchange{weakGet, bearer}); len(entries) != 0 {
		t.Fatalf("bearer-only template must not flag weak: %+v", entries)
	}
	// Weak cookie set on the GET, cookie POST served: weak
	// fires against the POST, hits = exposed exchanges.
	entries := Analyze([]models.Exchange{weakGet,
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
		cookiePost("bob", "https://api.example.test/v1/transfer", 201)})
	weak := byVerdict(entries, VerdictWeakCookie)
	if len(weak) != 1 || weak[0].Method != "POST" || weak[0].Hits != 2 ||
		!reflect.DeepEqual(weak[0].Identities, []string{"alice", "bob"}) {
		t.Fatalf("weak scoping: %+v", entries)
	}
	// Weak cookie on another template: no weak verdict here.
	other := weakGet
	other.URL = "https://api.example.test/v1/login"
	entries = Analyze([]models.Exchange{other,
		cookiePost("alice", "https://api.example.test/v1/transfer", 200)})
	if len(byVerdict(entries, VerdictWeakCookie)) != 0 {
		t.Fatalf("weak cookie on other template: %+v", entries)
	}
}

func TestWeakBothShapesAndStrongPlusWeak(t *testing.T) {
	post := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	post.ResponseHeaders = []models.HeaderRecord{
		setCookie(session("none", false), session("invalid", true)),
		{Name: "set-cookie", Present: false, Cookies: []models.CookieFlags{session("lax", true)}},
	}
	entries := Analyze([]models.Exchange{post})
	weak := byVerdict(entries, VerdictWeakCookie)
	if len(weak) != 1 || !reflect.DeepEqual(weak[0].WeakShapes,
		[]string{WeakInvalid, WeakNoneWithoutSecure}) {
		t.Fatalf("both weak shapes sorted: %+v", entries)
	}
	if !strings.Contains(weak[0].Detail(),
		"an invalid SameSite value and SameSite=None without Secure") {
		t.Fatalf("weak detail wrong: %s", weak[0].Detail())
	}
	// A present=false set-cookie record is not evidence:
	// the lax above must not have suppressed no-defence.
	if len(byVerdict(entries, VerdictNoDefence)) != 1 {
		t.Fatalf("absent set-cookie must not count: %+v", entries)
	}
	// Strong and weak session cookies together: the strong
	// one is an observed defence, the weak one still fires.
	post.ResponseHeaders = []models.HeaderRecord{
		setCookie(session("strict", true), session("none", false)),
	}
	entries = Analyze([]models.Exchange{post})
	if len(byVerdict(entries, VerdictNoDefence)) != 0 ||
		len(byVerdict(entries, VerdictWeakCookie)) != 1 {
		t.Fatalf("strong+weak: %+v", entries)
	}
	def := byVerdict(entries, VerdictDefence)
	if len(def) != 1 || !reflect.DeepEqual(def[0].Defences, []string{DefenceSameSite}) {
		t.Fatalf("strong+weak defence entry: %+v", entries)
	}
}

func TestResponseHeadersNotCapturedStillJudged(t *testing.T) {
	// Request headers captured, response headers nil: no
	// SameSite evidence either way; the request side still
	// judges, and no weak verdict can fire.
	post := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	post.ResponseHeaders = nil
	entries := Analyze([]models.Exchange{post})
	if len(entries) != 1 || entries[0].Verdict != VerdictNoDefence {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestSortingLoudFirstTemplateMethodVerdict(t *testing.T) {
	unjudged := models.Exchange{IdentityLabel: "alice", Method: "POST",
		URL: "https://api.example.test/a/thing", Status: 200}
	weakPost := cookiePost("alice", "https://api.example.test/b/thing", 200)
	weakPost.ResponseHeaders = []models.HeaderRecord{setCookie(session("invalid", true))}
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/b/thing", 200, "origin"), // quiet defence, /b
		unjudged, // quiet unjudgeable, /a — quiet sorts after loud despite template
		weakPost, // loud no-defence + loud weak, /b POST
		cookiePost("alice", "https://api.example.test/a/thing", 200), // loud no-defence, /a
		func() models.Exchange {
			e := cookiePost("alice", "https://api.example.test/b/thing", 200)
			e.Method = "DELETE" // loud no-defence, /b DELETE before POST
			return e
		}(),
	})
	type sig struct{ verdict, template, method string }
	var got []sig
	for _, e := range entries {
		got = append(got, sig{e.Verdict, e.Template, e.Method})
	}
	want := []sig{
		{VerdictNoDefence, "/a/thing", "POST"},
		{VerdictNoDefence, "/b/thing", "DELETE"},
		{VerdictWeakCookie, "/b/thing", "DELETE"},
		{VerdictNoDefence, "/b/thing", "POST"},
		{VerdictWeakCookie, "/b/thing", "POST"},
		{VerdictUnjudgeable, "/a/thing", "POST"},
		{VerdictDefence, "/b/thing", "POST"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sort order:\n got %+v\nwant %+v", got, want)
	}
}

func TestTemplateFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/users/11111111-1111-1111-1111-111111111111/transfer?next=/home", 200),
		cookiePost("alice", "https://api.example.test/v1/users/22222222-2222-2222-2222-222222222222/transfer", 200),
		cookiePost("alice", "https://api.example.test/v1/users/12345/transfer", 200),
		cookiePost("alice", "https://api.example.test/v1/users/507f1f77bcf86cd799439011/transfer", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 4 ||
		entries[0].Template != "/v1/users/{id}/transfer" {
		t.Fatalf("ID folding: %+v", entries)
	}
	// Token-shaped segment folds to {redacted}, never verbatim.
	token := "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC2dE4"
	entries = Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/reset/"+token+"/confirm", 200),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Template, token) ||
		!strings.Contains(entries[0].Template, "{redacted}") {
		t.Fatalf("token folding: %+v", entries)
	}
	// Unparseable URL and pathless URL both render "/",
	// but grouping is per host, so they stay two entries
	// (a posture/verdict never leaks across hosts).
	entries = Analyze([]models.Exchange{
		cookiePost("alice", "http://[::1", 200),
		cookiePost("alice", "https://api.example.test", 200),
	})
	if len(entries) != 2 || entries[0].Template != "/" || entries[1].Template != "/" {
		t.Fatalf("root template: %+v", entries)
	}
}

func TestCaseInsensitivityAndAbsentRecords(t *testing.T) {
	post := models.Exchange{
		IdentityLabel: "alice", Method: "post",
		URL: "https://api.example.test/v1/transfer", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Cookie", Present: true},
			{Name: "X-CSRF-Token", Present: true},
			{Name: "Origin", Present: false},
		},
		ResponseHeaders: []models.HeaderRecord{
			{Name: "Set-Cookie", Present: true,
				Cookies: []models.CookieFlags{session("invalid", true)}},
		},
	}
	entries := Analyze([]models.Exchange{post})
	def := byVerdict(entries, VerdictDefence)
	if len(def) != 1 || def[0].Method != "POST" ||
		!reflect.DeepEqual(def[0].Defences, []string{DefenceTokenHeader}) {
		t.Fatalf("case handling: %+v", entries)
	}
	if len(byVerdict(entries, VerdictWeakCookie)) != 1 {
		t.Fatalf("Set-Cookie case handling: %+v", entries)
	}
	// Cookie record present=false: not cookie-authenticated.
	post.RequestHeaders = []models.HeaderRecord{{Name: "cookie", Present: false}}
	post.ResponseHeaders = []models.HeaderRecord{}
	if entries := Analyze([]models.Exchange{post}); len(entries) != 0 {
		t.Fatalf("absent cookie record must skip: %+v", entries)
	}
}

func TestDetailValueFree(t *testing.T) {
	secret := "s3cr3t-session-value-do-not-leak"
	post := cookiePost("alice", "https://api.example.test/v1/transfer", 200, "x-csrf-token")
	post.RequestBody = "csrf_token=" + secret
	post.ResponseBody = `{"session":"` + secret + `"}`
	post.RequestHeaders[0].Value = secret
	post.RequestHeaders[1].Value = secret
	post.ResponseHeaders = []models.HeaderRecord{setCookie(session("none", false))}
	entries := Analyze([]models.Exchange{post})
	if len(entries) == 0 {
		t.Fatal("expected entries")
	}
	for _, e := range entries {
		blob := fmt.Sprintf("%+v %s", e, e.Detail())
		if strings.Contains(blob, secret) {
			t.Fatalf("secret leaked into entry: %s", blob)
		}
	}
}

func TestDetailHandBuiltEntries(t *testing.T) {
	// Unknown verdict and weak entry without shapes still
	// render a sane, value-free sentence.
	e := Entry{Verdict: "something_else", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "1 hit(s)") {
		t.Fatalf("unknown verdict detail: %s", e.Detail())
	}
	e = Entry{Verdict: VerdictWeakCookie, Hits: 2,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "a weak SameSite shape") ||
		!strings.Contains(e.Detail(), "defences observed: none") {
		t.Fatalf("shapeless weak detail: %s", e.Detail())
	}
	e.WeakShapes = []string{"some-future-shape"}
	if !strings.Contains(e.Detail(), "a weak SameSite shape") {
		t.Fatalf("unknown shape detail: %s", e.Detail())
	}
}

func TestEmptyInput(t *testing.T) {
	if out := Analyze(nil); len(out) != 0 {
		t.Fatalf("nil input: %+v", out)
	}
	if out := Analyze([]models.Exchange{}); len(out) != 0 {
		t.Fatalf("empty input: %+v", out)
	}
}
