package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://app.example.test/backups/", ResponseBody: body}
}

const apacheListing = `<html><head><title>Index of /backups</title></head><body>` +
	`<h1>Index of /backups</h1><table><tr><th>Name</th><th>Last modified</th></tr>` +
	`<tr><td><a href="../">Parent Directory</a></td></tr></table>` +
	`<address>Apache Server at app.example.test Port 443</address></body></html>`

const nginxListing = `<html><head><title>Index of /files/</title></head><body>` +
	`<h1>Index of /files/</h1><hr><pre><a href="../">../</a>` +
	`<a href="a.txt">a.txt</a> 01-Jan-2026 10:00 123</pre>` +
	`<p>Last modified</p></body></html>`

func TestServedLoud(t *testing.T) {
	for _, body := range []string{
		apacheListing,
		nginxListing,
		`<html><head><title>Index of /uploads</title></head><body>files</body></html>`,
		`<html><body><h1>Index of /uploads</h1></body></html>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed || !entries[0].Loud {
			t.Fatalf("body %.60s entries = %+v", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{page(apacheListing)})
	joined := strings.Join(entries[0].Markers, ",")
	for _, want := range []string{"title-index-of", "apache-footer", "last-modified-table"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("markers = %s, missing %s", joined, want)
		}
	}
}

func TestParentLinkLoudWeaker(t *testing.T) {
	body := `<html><body><a href="../">Parent Directory</a>` +
		`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a></body></html>`
	entries := Analyze([]models.Exchange{page(body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictParentLink || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	// Parent link alone, without a listing shape, is
	// ordinary navigation.
	nav := `<html><body><a href="../">Parent Directory</a><p>hello</p></body></html>`
	if entries := Analyze([]models.Exchange{page(nav)}); len(entries) != 0 {
		t.Fatalf("nav flagged: %+v", entries)
	}
	// Strong marker wins; no double-count as parent link.
	by := verdicts(Analyze([]models.Exchange{page(apacheListing)}))
	if _, ok := by[VerdictParentLink]; ok {
		t.Fatalf("double-counted: %+v", by)
	}
}

func TestNormalPageAndNon2xxIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<html><head><title>Backups</title></head><body><h1>Welcome</h1>` +
			`<a href="/home">Home</a></body></html>`),
		{IdentityLabel: "alice", Method: "GET", Status: 403,
			URL: "https://app.example.test/backups/", ResponseBody: apacheListing},
		{IdentityLabel: "alice", Method: "GET", Status: 404,
			URL: "https://app.example.test/backups/", ResponseBody: nginxListing},
	})
	// Panel 2026-12-13: the 403 listing body is now the
	// blocked-but-enabled verdict; the 404 stays ignored.
	if len(entries) != 1 || entries[0].Verdict != VerdictBlocked {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(apacheListing),
		{IdentityLabel: "bob", Method: "get", Status: 200,
			URL: "https://app.example.test/backups/", ResponseBody: apacheListing},
	})
	if len(entries) != 1 || entries[0].Hits != 2 || len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{VerdictServed, VerdictParentLink} {
		e := Entry{Template: "/backups", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Markers: []string{"title-index-of", "parent-directory-link", "file-listing-links"}}
		d := e.Detail()
		if !strings.Contains(d, "/backups") || !strings.Contains(d, "signal only") ||
			!strings.Contains(d, "fix") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
