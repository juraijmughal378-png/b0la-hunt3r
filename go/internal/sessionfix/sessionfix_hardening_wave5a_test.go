package sessionfix

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5A: browsers strip tab/newline anywhere in a URL and
// resolve backslashes as separators for special schemes and
// protocol-relative URLs; those spellings of /login must
// judge as /login, not slip past as an unknown route.
func TestWave5ABrowserURLSpellings(t *testing.T) {
	for _, login := range []string{
		"https://api.example.test/lo\tgin",
		"https://api.example.test/lo\ngin",
		"  https://api.example.test/login",
		`//api.example.test\login`,
		`https:\\api.example.test\login`,
	} {
		pre := "https://api.example.test/"
		if strings.HasPrefix(login, "//") {
			pre = "//api.example.test/"
		}
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "anonymous", Method: "GET", Status: 200,
				URL: pre, ResponseHeaders: sessionCookie()},
			{IdentityLabel: "alice", Method: "POST", Status: 302,
				URL: login, ResponseHeaders: noHeaders()},
		})
		if _, ok := verdicts(entries)[VerdictNoRotation]; !ok {
			t.Fatalf("login %q entries = %+v, want no_rotation", login, entries)
		}
	}
}

// Wave5A: bracket/dotted carriers a binder unwraps
// (data[sid][x], sid[foo], data.sid) carry the session ID
// exactly like a bare sid parameter.
func TestWave5ANestedSessionParamCarriers(t *testing.T) {
	for _, raw := range []string{
		"https://api.example.test/a?data[sid][x]=fakevalue",
		"https://api.example.test/a?sid[foo]=fakevalue",
		"https://api.example.test/a?data.sid=fakevalue",
		"https://api.example.test/a?sid.value=fakevalue",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: raw},
		})
		if _, ok := verdicts(entries)[VerdictIDInURL]; !ok {
			t.Fatalf("%s entries = %+v, want id_in_url", raw, entries)
		}
	}
	for _, raw := range []string{
		"https://api.example.test/a?data[sidney]=fakevalue",
		"https://api.example.test/a?valid.sidney=fakevalue",
	} {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", Status: 200, URL: raw},
		})
		if len(entries) != 0 {
			t.Fatalf("%s entries = %+v, want none", raw, entries)
		}
	}
}

// Wave5A: the same template/verdict on two hosts is two
// pieces of evidence; merging them misstates hits and
// identities per host (smuggleguard origin precedent).
func TestWave5ACrossHostNotMerged(t *testing.T) {
	var exchanges []models.Exchange
	for _, host := range []string{"a.example.test", "b.example.test"} {
		exchanges = append(exchanges,
			models.Exchange{IdentityLabel: "anonymous", Method: "GET", Status: 200,
				URL: "https://" + host + "/", ResponseHeaders: sessionCookie()},
			models.Exchange{IdentityLabel: "alice", Method: "POST", Status: 302,
				URL: "https://" + host + "/login", ResponseHeaders: noHeaders()},
		)
	}
	entries := Analyze(exchanges)
	n := 0
	for _, e := range entries {
		if e.Verdict == VerdictNoRotation {
			n++
			if e.Hits != 1 {
				t.Fatalf("entry hits = %d, want 1 per host: %+v", e.Hits, entries)
			}
		}
	}
	if n != 2 {
		t.Fatalf("no_rotation entries = %d, want 2 (one per host): %+v", n, entries)
	}
}

// Wave5A: a hand-built template carrying a query/fragment
// must not print its values through Detail.
func TestWave5AHandBuiltDetailTemplateQueryScrubbed(t *testing.T) {
	for _, template := range []string{
		"/login?password=hunter2value",
		"/login#token=hunter2value",
	} {
		d := Entry{Template: template, Method: "GET", Verdict: VerdictIDInURL,
			Loud: true, Hits: 1, Shapes: []string{"sid"}}.Detail()
		if strings.Contains(d, "hunter2value") || strings.Contains(d, "password=") {
			t.Fatalf("detail leaks template query: %s", d)
		}
	}
}
