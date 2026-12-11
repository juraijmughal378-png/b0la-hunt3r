package cachedeception

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  body,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

const privateBody = `{"email":"alice@example.test","balance":42}`

func TestPrivateWithStaticSuffixServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, privateBody),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Method != "GET" || e.Endpoint != "https://app.example.test/account" ||
		e.Suffix != ".css" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200}) {
		t.Fatalf("entry = %+v", e)
	}
	if !strings.Contains(e.Detail(), "declared cache policy is judged by header-policy") {
		t.Fatalf("detail must state the header limit: %s", e.Detail())
	}
}

func TestPrivatePathParamSuffixServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/api/me;.css", 200, `{"access_token":"x"}`),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Endpoint != "https://app.example.test/api/me" || e.Suffix != ";.css" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestStaticSuffixServedWithoutPrivateJSON(t *testing.T) {
	for _, body := range []string{
		"",                             // empty
		"body { color: red; }",         // a real stylesheet
		`{"name":"Alice"}`,             // JSON, no private field
		`<html>email: a@b.test</html>`, // private word, not JSON
		`{"note":"\"email\": 1"}`,      // private word inside a value
		`{"tokenized":true}`,           // not a token field part
		`"email"`,                      // JSON scalar, no field names
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/profile/avatar.png", 200, body),
		}))
		if e.Verdict != VerdictStaticSuffixServed {
			t.Fatalf("body %q verdict = %s", body, e.Verdict)
		}
		if e.Endpoint != "https://app.example.test/profile/avatar" || e.Suffix != ".png" {
			t.Fatalf("body %q entry = %+v", body, e)
		}
	}
}

func TestStaticSuffixRefused(t *testing.T) {
	for _, status := range []int{0, 302, 401, 403, 404, 500} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/wallet.js", status, privateBody),
		}))
		if e.Verdict != VerdictStaticSuffixRefused {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
}

func TestPrivateJSONNeedsExactly200(t *testing.T) {
	// Private JSON at another 2xx is served shape, not loud;
	// the loud verdict is the 200 serve a cache would store.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/billing.css", 201, privateBody),
	}))
	if e.Verdict != VerdictStaticSuffixServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestAllPrivateSegmentsAndSuffixes(t *testing.T) {
	for _, segment := range []string{
		"account", "profile", "settings", "me",
		"dashboard", "orders", "wallet", "billing",
	} {
		for _, suffix := range []string{
			".css", ".js", ".png", ".jpg", ".svg", ".ico", ".woff2",
		} {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", "https://app.example.test/api/"+segment+suffix, 200, privateBody),
			}))
			if e.Verdict != VerdictPrivateWithStaticSuffixServed || e.Suffix != suffix {
				t.Fatalf("%s%s entry = %+v", segment, suffix, e)
			}
		}
		// The ;<suffix> path-parameter form of the same segment.
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/"+segment+";.css", 200, privateBody),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed || e.Suffix != ";.css" {
			t.Fatalf("%s;.css entry = %+v", segment, e)
		}
	}
}

func TestPrivateFieldNameVariants(t *testing.T) {
	for _, body := range []string{
		`{"email":"a@b.test"}`,
		`{"email_address":"a@b.test"}`,
		`{"userEmail":"a@b.test"}`,
		`{"balance":1}`,
		`{"account_balance":1}`,
		`{"accountBalance":1}`,
		`{"token":"x"}`,
		`{"access_token":"x"}`,
		`{"authToken":"x"}`,
		`{"user":{"contact":{"email":"a@b.test"}}}`,
		`[{"orders":[]},{"wallet":{"balance":1}}]`,
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/dashboard.css", 200, body),
		}))
		if e.Verdict != VerdictPrivateWithStaticSuffixServed {
			t.Fatalf("body %s verdict = %s", body, e.Verdict)
		}
	}
}

func TestSuffixAppendedBelowPrivatePath(t *testing.T) {
	// The /orders/anything.css spelling: a private segment
	// anywhere in the path, static suffix on the final one.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/orders/anything.css", 200, privateBody),
	}))
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Endpoint != "https://app.example.test/orders/anything" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
}

func TestNormalStaticAssetsOnPublicPathsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/static/app.css", 200, "body{}"),
		ex("alice", "GET", "https://app.example.test/assets/logo.png", 200, ""),
		ex("alice", "GET", "https://app.example.test/favicon.ico", 200, ""),
		ex("alice", "GET", "https://app.example.test/fonts/main.woff2", 200, ""),
		// Even private-looking JSON on a public static path
		// is not this shape: no private segment.
		ex("alice", "GET", "https://app.example.test/static/data.js", 200, privateBody),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonDeceptionTrafficIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account", 200, privateBody),         // no suffix
		ex("alice", "GET", "https://app.example.test/account.json", 200, privateBody),    // suffix not static-listed
		ex("alice", "GET", "https://app.example.test/account.jpeg", 200, privateBody),    // .jpeg not listed
		ex("alice", "GET", "https://app.example.test/accounting/app.css", 200, ""),       // substring only
		ex("alice", "GET", "https://app.example.test/myaccount.css", 200, privateBody),   // substring only
		ex("alice", "GET", "https://app.example.test/my-account.css", 200, privateBody),  // compound, not exact
		ex("alice", "GET", "https://app.example.test/account.min.css", 200, ""),          // stem not exact, no private segment
		ex("alice", "GET", "https://app.example.test/account;foo.css", 200, privateBody), // ;-param not exactly a suffix
		ex("alice", "GET", "https://app.example.test/account;v=1", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/app.css/account", 200, privateBody), // suffix not final
		ex("alice", "GET", "ftp://app.example.test/account.css", 200, privateBody),       // other scheme
		ex("alice", "GET", "/account.css", 200, privateBody),                             // relative
		ex("alice", "GET", "://not a url", 200, privateBody),                             // malformed
		ex("alice", "GET", "", 0, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "get", "https://APP.example.test/orders/42.css?next=/secret", 200, privateBody),
		ex("alice", "GET", "https://app.example.test/orders/7.css", 403, ""),
		ex("alice", "GET", "https://app.example.test/orders/550e8400-e29b-41d4-a716-446655440000.css/", 200, `{"name":"x"}`),
		ex("bob", "GET", "https://app.example.test/orders/42.css", 200, privateBody),
	}))
	if e.Endpoint != "https://app.example.test/orders/{id}" || e.Suffix != ".css" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Hits != 4 || e.Method != "GET" {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
	// One private 200 makes the group loud, refusals included.
	if e.Verdict != VerdictPrivateWithStaticSuffixServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestGroupingSeparatesMethodEndpointAndSuffix(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/account.css", 200, ""),
		ex("alice", "GET", "https://app.example.test/account.js", 200, ""),
		ex("alice", "GET", "https://app.example.test/account;.css", 200, ""),
		ex("alice", "POST", "https://app.example.test/account.css", 200, ""),
		ex("alice", "GET", "https://app.example.test/Account.CSS", 200, ""), // folds into the first group
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Endpoint != "https://app.example.test/account" {
			t.Fatalf("endpoint = %s", e.Endpoint)
		}
		wantHits := 1
		if e.Method == "GET" && e.Suffix == ".css" {
			wantHits = 2
		}
		if e.Hits != wantHits {
			t.Fatalf("entry = %+v, want %d hits", e, wantHits)
		}
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://z.example.test/account.css", 403, ""),          // refused
		ex("alice", "GET", "https://m.example.test/account.css", 200, ""),          // served
		ex("alice", "GET", "https://b.example.test/account.css", 200, privateBody), // private
		ex("alice", "GET", "https://a.example.test/account.css", 200, privateBody), // private, earlier endpoint
	})
	want := []struct{ verdict, endpoint string }{
		{VerdictPrivateWithStaticSuffixServed, "https://a.example.test/account"},
		{VerdictPrivateWithStaticSuffixServed, "https://b.example.test/account"},
		{VerdictStaticSuffixServed, "https://m.example.test/account"},
		{VerdictStaticSuffixRefused, "https://z.example.test/account"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Endpoint, w.verdict, w.endpoint)
		}
	}
}

func TestDetailValueFreeForEveryVerdict(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://alice:"+secret+"@a.example.test/account.css?token="+secret, 200,
			`{"email":"`+secret+`","access_token":"`+secret+`"}`),
		ex("alice", "GET", "https://b.example.test/profile.png?next="+secret, 200, secret),
		ex("alice", "GET", "https://c.example.test/wallet.js?next="+secret, 403, secret),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
	for _, verdict := range []string{
		VerdictPrivateWithStaticSuffixServed,
		VerdictStaticSuffixServed,
		VerdictStaticSuffixRefused,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
