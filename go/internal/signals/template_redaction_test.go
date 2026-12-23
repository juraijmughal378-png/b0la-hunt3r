package signals

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/existoracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recorder"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sarif"
)

// Wave 9 regression: a non-key-shaped token planted as a
// path segment must not survive verbatim into any
// endpoint template, family, SARIF location or signals
// roll-up subject/detail. Before wave 9 every module
// kept such segments verbatim (only apikeyleak redacted
// key-shaped ones).

// Assembled at runtime from short parts: no
// credential-shaped literal in the repo (wave 17A).
var plantedToken = strings.Join([]string{
	"Ab3d", "Ef6h", "IjKl", "MnOp", "QrSt", "UvWx", "Yz01",
	"2345", "6789",
}, "")

func TestPlantedTokenRedactedAcrossTemplates(t *testing.T) {
	url := "https://api.example.test/reset/" + plantedToken + "/confirm/1043"
	cases := map[string]string{
		"existoracle": existoracle.EndpointTemplate("GET", url),
		"ownership":   ownership.EndpointFamily("GET "+url, ""),
	}
	for name, template := range cases {
		if strings.Contains(template, plantedToken) {
			t.Errorf("%s template leaks planted token: %q", name, template)
		}
		if !strings.Contains(template, "{redacted}") {
			t.Errorf("%s template = %q, want {redacted}", name, template)
		}
	}
	// Unparseable URLs never render verbatim either.
	if got := existoracle.EndpointTemplate("GET", "https://api.example.test/%zz/"+plantedToken); strings.Contains(got, plantedToken) {
		t.Errorf("existoracle unparseable template leaks token: %q", got)
	}
	// SARIF artifact URI + logical location.
	log := sarif.BuildLog([]sarif.FlaggedVerdict{{
		Verdict: models.AccessVerdict{
			IdentityLabel: "bob", ObjectID: "42",
			Expected: "denied", Verdict: "policy_violation",
			Detail: "content returned",
		},
		Method: "GET", URL: url + "?session=" + plantedToken, Status: 200,
	}}, nil)
	raw, err := log.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), plantedToken) {
		t.Fatalf("SARIF log leaks planted token:\n%s", raw)
	}
	if !strings.Contains(string(raw), "{redacted}") {
		t.Fatalf("SARIF log has no {redacted}:\n%s", raw)
	}
}

// TestPlantedTokenNeverReachesSignals plants the token as
// an extra path segment in every shipped sample fixture
// exchange and asserts the roll-up output (subjects and
// details, JSON-rendered) never contains it, while at
// least one subject shows the {redacted} fold — proving
// templates really flowed through the shared rule.
func TestPlantedTokenNeverReachesSignals(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "examples")
	exports, err := filepath.Glob(filepath.Join(dir, "*-sample-export.json"))
	if err != nil || len(exports) == 0 {
		t.Fatalf("sample exports: %v (%d)", err, len(exports))
	}
	var exchanges []models.Exchange
	for _, path := range exports {
		loaded, err := recorder.LoadExchanges(path)
		if err != nil {
			t.Fatalf("load %s: %v", path, err)
		}
		for _, ex := range loaded {
			ex.URL = plantTokenSegment(ex.URL)
			exchanges = append(exchanges, ex)
		}
	}
	found := Collect(exchanges, nil)
	if len(found) == 0 {
		t.Fatal("no signals from planted fixtures")
	}
	raw, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), plantedToken) {
		t.Fatalf("signals roll-up leaks planted token")
	}
	redacted := 0
	for _, s := range found {
		if strings.Contains(s.Subject, "{redacted}") {
			redacted++
		}
	}
	if redacted == 0 {
		t.Fatalf("no signal subject shows {redacted}; subjects: %v", subjects(found))
	}
	t.Logf("planted fixtures: %d exchanges, %d signals, %d subjects with {redacted}",
		len(exchanges), len(found), redacted)
}

func subjects(found []Signal) []string {
	out := make([]string, 0, len(found))
	for _, s := range found {
		out = append(out, s.Module+":"+s.Subject)
	}
	return out
}

// plantTokenSegment inserts the planted token as a path
// segment before any query string.
func plantTokenSegment(rawURL string) string {
	base, query, hasQuery := strings.Cut(rawURL, "?")
	base = strings.TrimSuffix(base, "/") + "/" + plantedToken
	if hasQuery {
		return base + "?" + query
	}
	return base
}

// FuzzCollectNeverLeaksPlantedToken drives the roll-up
// with random exchanges whose URLs carry the planted
// token segment; no subject or detail may contain it.
func FuzzCollectNeverLeaksPlantedToken(f *testing.F) {
	f.Add("GET", "/api/documents/1043", 200, `{"id":1043,"owner_id":1}`)
	f.Add("POST", "/admin/users/7/delete", 403, `{"error":"forbidden"}`)
	f.Add("GET", "/reset/confirm", 200, `{"ok":true}`)
	f.Fuzz(func(t *testing.T, method, path string, status int, body string) {
		if len(method) > 16 || len(path) > 512 || len(body) > 4096 {
			t.Skip()
		}
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		exchanges := []models.Exchange{
			{IdentityLabel: "alice", Method: method,
				URL:    "https://api.example.test" + path + "/" + plantedToken,
				Status: status, ResponseBody: body},
			{IdentityLabel: "bob", Method: method,
				URL:    "https://api.example.test" + path + "/" + plantedToken,
				Status: status, ResponseBody: body},
		}
		for _, s := range Collect(exchanges, nil) {
			if strings.Contains(s.Subject, plantedToken) ||
				strings.Contains(s.Detail, plantedToken) {
				t.Fatalf("signal leaks planted token: %+v", s)
			}
		}
	})
}
