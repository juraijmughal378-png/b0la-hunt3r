package hostinject

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
	}
}

func exBody(identity, method, url string, status int, body string) models.Exchange {
	e := ex(identity, method, url, status)
	e.RequestBody = body
	return e
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestHostParamServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/password/reset?host=evil.example.test", 200),
	}))
	if e.Verdict != VerdictHostParamServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Method != "POST" || e.Endpoint != "https://app.example.test/password/reset" ||
		e.Param != "host" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestAllHostParamNames(t *testing.T) {
	for _, name := range []string{
		"host", "hostname", "x-forwarded-host", "x-host",
		"forwarded", "base_url", "site_url", "domain",
		// Normalised spellings of the same names.
		"Host", "X-Forwarded-Host", "XForwardedHost",
		"baseUrl", "site-url", "DOMAIN",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?"+name+"=evil.example.test", 200),
		}))
		if e.Verdict != VerdictHostParamServed || e.Param != name {
			t.Fatalf("param %s entry = %+v", name, e)
		}
	}
}

func TestHostParamInBody(t *testing.T) {
	// JSON field, nested, and form-encoded field both count.
	e := only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://app.example.test/reset", 200,
			`{"account":{"base_url":"https://evil.example.test"}}`),
	}))
	if e.Verdict != VerdictHostParamServed || e.Param != "base_url" {
		t.Fatalf("json entry = %+v", e)
	}
	e = only(t, Analyze([]models.Exchange{
		exBody("alice", "POST", "https://app.example.test/reset", 204,
			"email=a%40b.test&x-forwarded-host=evil.example.test"),
	}))
	if e.Verdict != VerdictHostParamServed || e.Param != "x-forwarded-host" {
		t.Fatalf("form entry = %+v", e)
	}
}

func TestUserinfoURLServed(t *testing.T) {
	for _, rawURL := range []string{
		"https://user:pass@app.example.test/reset",
		"https://user@app.example.test/reset",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", rawURL, 200),
		}))
		if e.Verdict != VerdictUserinfoURLServed || e.Param != ParamUserinfo {
			t.Fatalf("%s entry = %+v", rawURL, e)
		}
		if e.Endpoint != "https://app.example.test/reset" {
			t.Fatalf("endpoint = %s", e.Endpoint)
		}
	}
}

func TestHostParamRefused(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 403),
		ex("bob", "GET", "https://app.example.test/reset?host=evil.example.test", 400),
	}))
	if e.Verdict != VerdictHostParamRefused || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Statuses, []int{400, 403}) ||
		!reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestServedOutranksRefusedInGroup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?domain=evil.example.test", 403),
		ex("alice", "GET", "https://app.example.test/reset?domain=evil.example.test", 200),
	}))
	if e.Verdict != VerdictHostParamServed || e.Hits != 2 ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
	// Same for userinfo: a refusal before the serve stays
	// visible in Statuses once the group is inventoried.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://user:pass@app.example.test/reset", 403),
		ex("alice", "GET", "https://user:pass@app.example.test/reset", 200),
	}))
	if e.Verdict != VerdictUserinfoURLServed || e.Hits != 2 ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestUnjudgeableGroupsOmitted(t *testing.T) {
	// No 2xx serve and not only 4xx refusals: no verdict
	// covers the group, so nothing is inventoried. A
	// userinfo URL that was never served is likewise
	// omitted (there is no userinfo refused verdict).
	for _, status := range []int{0, 302, 500} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", status),
		}); len(entries) != 0 {
			t.Fatalf("host param status %d entries = %+v", status, entries)
		}
	}
	for _, status := range []int{0, 302, 403, 500} {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://user:pass@app.example.test/reset", status),
		}); len(entries) != 0 {
			t.Fatalf("userinfo status %d entries = %+v", status, entries)
		}
	}
	// A refusal mixed with a 5xx is not "only refused".
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 403),
		ex("alice", "GET", "https://app.example.test/reset?host=evil.example.test", 500),
	}); len(entries) != 0 {
		t.Fatalf("mixed entries = %+v", entries)
	}
}

func TestBenignAndEmptyParamsIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/reset?email=a@b.test&next=/home", 200),
		ex("alice", "GET", "https://app.example.test/reset?host=", 200),    // empty value
		ex("alice", "GET", "https://app.example.test/reset?hostname", 200), // no value
		ex("alice", "GET", "https://app.example.test/users/42", 200),       // no host shape at all
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"host":""}`),
		exBody("alice", "POST", "https://app.example.test/reset", 200, `{"host":42}`),
		ex("alice", "GET", "://not a url?host=evil.example.test", 200), // malformed
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestValuesNeverRecorded(t *testing.T) {
	const (
		hostValue = "evil-attacker-host-98765.example.test"
		username  = "secret-user-98765"
		password  = "secret-pass-98765"
	)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://app.example.test/reset?host="+hostValue, 200),
		exBody("alice", "POST", "https://app.example.test/confirm", 200,
			`{"base_url":"https://`+hostValue+`"}`),
		ex("alice", "GET", "https://"+username+":"+password+"@app.example.test/reset", 200),
		ex("alice", "GET", "https://app.example.test/verify?domain="+hostValue, 403),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		blob := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, secret := range []string{hostValue, username, password} {
			if strings.Contains(blob, secret) {
				t.Fatalf("value %q leaked in %s", secret, blob)
			}
		}
		if e.Detail() == "" || !strings.Contains(e.Detail(), e.Param) {
			t.Fatalf("detail should name the parameter only: %s", e.Detail())
		}
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "get", "https://APP.example.test/reset/42?host=evil.example.test&host=other.example.test", 200),
		ex("alice", "GET", "https://app.example.test/reset/7?host=evil.example.test", 403),
		ex("alice", "GET", "https://app.example.test/reset/550e8400-e29b-41d4-a716-446655440000/?host=evil.example.test", 200),
		ex("bob", "GET", "https://app.example.test/reset/42?host=evil.example.test", 200),
	}))
	if e.Method != "GET" || e.Endpoint != "https://app.example.test/reset/{id}" || e.Param != "host" {
		t.Fatalf("entry = %+v", e)
	}
	// Hits count parameter occurrences: the duplicated
	// query parameter counts twice.
	if e.Hits != 5 {
		t.Fatalf("hits = %d", e.Hits)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 403}) {
		t.Fatalf("entry = %+v", e)
	}
	if e.Verdict != VerdictHostParamServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/a?host=evil.example.test", 403), // refused
		ex("alice", "GET", "https://user:pass@app.example.test/b", 200),              // userinfo served
		ex("alice", "POST", "https://app.example.test/c?domain=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/d?host=evil.example.test", 200),
		ex("alice", "GET", "https://app.example.test/d?base_url=evil.example.test", 200),
	})
	want := []struct{ verdict, method, endpoint, param string }{
		{VerdictHostParamServed, "GET", "https://app.example.test/d", "base_url"},
		{VerdictHostParamServed, "GET", "https://app.example.test/d", "host"},
		{VerdictHostParamServed, "POST", "https://app.example.test/c", "domain"},
		{VerdictUserinfoURLServed, "GET", "https://app.example.test/b", ParamUserinfo},
		{VerdictHostParamRefused, "GET", "https://app.example.test/a", "host"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		got := entries[i]
		if got.Verdict != w.verdict || got.Method != w.method ||
			got.Endpoint != w.endpoint || got.Param != w.param {
			t.Fatalf("entries[%d] = %+v, want %+v", i, got, w)
		}
	}
}

func TestDetailForEveryVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/a?host=evil.example.test", 200),
		ex("alice", "GET", "https://user:pass@app.example.test/b", 200),
		ex("alice", "GET", "https://app.example.test/c?host=evil.example.test", 403),
	})
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
	for _, verdict := range []string{
		VerdictHostParamServed, VerdictUserinfoURLServed, VerdictHostParamRefused,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
	// Served verdicts stay signals, not findings.
	for _, e := range entries {
		if e.Verdict != VerdictHostParamRefused &&
			!strings.Contains(e.Detail(), "signal only") {
			t.Fatalf("detail must stay a signal: %s", e.Detail())
		}
	}
}

func TestRelativeURLHostParam(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/reset?host=evil.example.test", 200),
	}))
	if e.Endpoint != "/reset" || e.Verdict != VerdictHostParamServed {
		t.Fatalf("entry = %+v", e)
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
