package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-AK second pass (2026-12-28): hidden-element false
// positives, h4/absolute-URL evasions, self-link
// counting, and PII/overlong template segments. Fake
// values assembled from parts only.

func TestReview20261228bHiddenElementsQuiet(t *testing.T) {
	quiet := []string{
		`<html><body><h1 hidden>Index of /backups</h1><p>hi</p></body></html>`,
		`<html><body><h1 style="display:none">Index of /backups</h1><p>hi</p></body></html>`,
		`<html><body><h2 aria-hidden="true">Index of /backups</h2><p>hi</p></body></html>`,
		`<html><body><div style="display:none"><h1>Index of /backups</h1></div><p>hi</p></body></html>`,
		// Parent link in a hidden nav menu is not a listing.
		`<html><body><a href="../" style="display: none">Parent Directory</a>` +
			`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a></body></html>`,
	}
	for _, body := range quiet {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("hidden element fabricated listing: %s -> %+v", body, entries)
		}
	}
	// Positive controls: visible heading / parent link flag.
	for _, body := range []string{
		`<html><body><h1>Index of /backups</h1></body></html>`,
		`<html><body><h1 style="color:red">Index of /backups</h1></body></html>`,
		`<html><body><a href="../">Parent Directory</a>` +
			`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a></body></html>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 1 {
			t.Fatalf("visible listing missed: %s -> %+v", body, entries)
		}
	}
}

func TestReview20261228bH4AndAbsolute(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<html><body><h4>Index of /backups</h4></body></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed ||
		!strings.Contains(strings.Join(entries[0].Markers, ","), "h4-index-of") {
		t.Fatalf("h4 listing heading missed: %+v", entries)
	}
	if d := entries[0].Detail(); !strings.Contains(d, "h4-index-of") {
		t.Fatalf("detail dropped h4 marker: %q", d)
	}
	// Themed listing with absolute-URL parent/file links.
	body := `<html><body><a href="https://app.example.test/">Parent Directory</a>` +
		`<a href="https://app.example.test/backups/a.zip">a.zip</a>` +
		`<a href="https://app.example.test/backups/b.zip">b.zip</a></body></html>`
	entries = Analyze([]models.Exchange{page(body)})
	if len(entries) != 1 || entries[0].Verdict != VerdictParentLink {
		t.Fatalf("absolute-URL listing missed: %+v", entries)
	}
	// Controls: 404 quoting a heading stays quiet; javascript parent href stays quiet.
	ex404 := page(apacheListing)
	ex404.Status = 404
	if entries := Analyze([]models.Exchange{ex404}); len(entries) != 0 {
		t.Fatalf("404 fabricated blocked listing: %+v", entries)
	}
	js := `<html><body><a href="javascript:void(0)">Parent Directory</a>` +
		`<a href="https://app.example.test/backups/a.zip">a</a>` +
		`<a href="https://app.example.test/backups/b.zip">b</a></body></html>`
	if entries := Analyze([]models.Exchange{page(js)}); len(entries) != 0 {
		t.Fatalf("javascript parent fabricated listing: %+v", entries)
	}
}

func TestReview20261228bSelfLinkCountingHonesty(t *testing.T) {
	parent := `<a href="../">Parent Directory</a>`
	quiet := []string{
		// Absolute sort link to self is not a listed file.
		parent + `<a href="/backups/?C=N;O=D">Name</a><a href="a.zip">a.zip</a>`,
		// Absolute self link is not a listed file.
		parent + `<a href="/backups/">here</a><a href="a.zip">a.zip</a>`,
		parent + `<a href="https://app.example.test/backups/">here</a><a href="a.zip">a.zip</a>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			page(`<html><body>` + body + `</body></html>`),
		})
		if len(entries) != 0 {
			t.Fatalf("self link fabricated listing: %s -> %+v", body, entries)
		}
	}
	// Positive control: parent plus two real files flags,
	// including a subdirectory link.
	body := parent + `<a href="/backups/sub/">sub/</a><a href="a.zip">a.zip</a>`
	entries := Analyze([]models.Exchange{
		page(`<html><body>` + body + `</body></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictParentLink {
		t.Fatalf("genuine parent listing missed: %+v", entries)
	}
}

func TestReview20261228bTemplatePIIAndOverlong(t *testing.T) {
	phoneSpaced := strings.Join([]string{"+92", "300", "1234567"}, " ")
	cardUnderscored := strings.Join([]string{"4111", "1111", "1111", "1111"}, "_")
	overlong := strings.Repeat("word-", 40) + "end"
	paths := []string{
		"/users/" + strings.ReplaceAll(phoneSpaced, " ", "%20"),
		"/users/" + cardUnderscored,
		"/x/" + overlong,
	}
	for _, path := range paths {
		ex := page(apacheListing)
		ex.URL = "https://app.example.test" + path
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 {
			t.Fatalf("%s: entries %+v", path, entries)
		}
		for _, leak := range []string{phoneSpaced, cardUnderscored, overlong} {
			if strings.Contains(entries[0].Template, leak) ||
				strings.Contains(entries[0].Detail(), leak) {
				t.Fatalf("template/detail echoed %q: %s %q",
					leak, entries[0].Template, entries[0].Detail())
			}
		}
		hand := Entry{Verdict: VerdictServed, Method: "GET",
			Template: strings.ReplaceAll(path, "%20", " "), Hits: 1,
			Identities: []string{"alice"}, Statuses: []int{200},
			Markers: []string{"title-index-of"}}
		for _, leak := range []string{phoneSpaced, cardUnderscored, overlong} {
			if strings.Contains(hand.Detail(), leak) {
				t.Fatalf("hand-built detail echoed %q: %q", leak, hand.Detail())
			}
		}
	}
	// Phone-shaped identity label must not print.
	phone := strings.Join([]string{"+92", "300", "1234567"}, "-")
	ex := page(apacheListing)
	ex.IdentityLabel = phone
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 ||
		strings.Contains(strings.Join(entries[0].Identities, ","), phone) ||
		strings.Contains(entries[0].Detail(), phone) {
		t.Fatalf("phone identity leaked: %+v", entries)
	}
	// Positive control: ordinary identity/route survive.
	ex = page(apacheListing)
	ex.URL = "https://app.example.test/password-reset/"
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Template != "/password-reset" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("ordinary route/identity folded: %+v", entries)
	}
}
