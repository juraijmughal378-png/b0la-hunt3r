package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-J review (2026-12-28): credential/PII template
// segments, disguised Content-Type, parent-link file
// counting honesty, h3 headings, noscript inertness,
// identity case twins. Fake secret/PII values are assembled at
// runtime from parts only.

func TestReview20261228TemplateCredentialAndPII(t *testing.T) {
	pass := strings.Join([]string{"hun", "ter", "2"}, "")
	phone := strings.Join([]string{"+92", "300", "1234567"}, "-")
	card := strings.Join([]string{"4111", "1111", "1111", "1111"}, "-")
	disguised := "ｗｈｓｅｃ＿" + strings.Repeat("z", 24)
	paths := []string{
		"/x/sessionKey=" + pass,
		"/x/password=" + pass,
		"/users/" + phone,
		"/users/" + card,
		"/x/" + disguised,
	}
	for _, path := range paths {
		ex := page(apacheListing)
		ex.URL = "https://app.example.test" + path
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 {
			t.Fatalf("%s: entries %+v", path, entries)
		}
		for _, leak := range []string{pass, phone, card, disguised} {
			if strings.Contains(entries[0].Template, leak) ||
				strings.Contains(entries[0].Detail(), leak) {
				t.Fatalf("template/detail echoed %q: %s %q",
					leak, entries[0].Template, entries[0].Detail())
			}
		}
		hand := Entry{Verdict: VerdictServed, Method: "GET",
			Template: path, Hits: 1, Identities: []string{"alice"},
			Statuses: []int{200}, Markers: []string{"title-index-of"}}
		for _, leak := range []string{pass, phone, card, disguised} {
			if strings.Contains(hand.Detail(), leak) {
				t.Fatalf("hand-built detail echoed %q: %q", leak, hand.Detail())
			}
		}
	}
	// Expanded credential prefixes as identity labels.
	for _, prefix := range []string{"glrt-", "pypi-", "dop_v1_", "shpat_", "gsk_"} {
		label := prefix + strings.Repeat("z", 24)
		ex := page(apacheListing)
		ex.IdentityLabel = label
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 ||
			strings.Contains(strings.Join(entries[0].Identities, ","), prefix) {
			t.Fatalf("identity label %s... leaked: %+v", prefix, entries)
		}
	}
	// Positive control: ordinary route words survive.
	ex := page(apacheListing)
	ex.URL = "https://app.example.test/password-reset/"
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || entries[0].Template != "/password-reset" {
		t.Fatalf("route word folded: %+v", entries)
	}
}

func TestReview20261228DisguisedContentType(t *testing.T) {
	for _, h := range []models.HeaderRecord{
		{Name: "Content-\u200bType", Value: "text/plain", Present: true},
		{Name: "Content-Type", Value: "text／plain", Present: true},
		{Name: "Content-Type", Value: "text/\u200bplain", Present: true},
		{Name: "Ｃｏｎｔｅｎｔ-Ｔｙｐｅ", Value: "ｔｅｘｔ／ｐｌａｉｎ", Present: true},
	} {
		ex := page(apacheListing)
		ex.ResponseHeaders = []models.HeaderRecord{h}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("disguised non-HTML %q=%q fabricated listing: %+v",
				h.Name, h.Value, entries)
		}
	}
	// Positive controls: real HTML (and no content type)
	// listings still flag.
	for _, headers := range [][]models.HeaderRecord{
		{{Name: "Content-Type", Value: "text/html; charset=utf-8", Present: true}},
		nil,
	} {
		ex := page(apacheListing)
		ex.ResponseHeaders = headers
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 1 {
			t.Fatalf("HTML listing missed with headers %v: %+v", headers, entries)
		}
	}
}

func TestReview20261228ParentLinkCountingHonesty(t *testing.T) {
	parent := `<a href="../">Parent Directory</a>`
	quiet := []string{
		// Apache sort links are not listed files.
		parent + `<a href="?C=N;O=D">Name</a><a href="?C=M;O=A">Modified</a>`,
		// Fragment variants of one file are one file.
		parent + `<a href="a.zip#1">a</a><a href="a.zip#2">a again</a>`,
		// Query variants of one file are one file.
		parent + `<a href="a.zip?dl=1">a</a><a href="a.zip?dl=2">a again</a>`,
		// Self/parent hrefs are navigation, not files.
		parent + `<a href="./">here</a><a href="../">up</a>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			page(`<html><body>` + body + `</body></html>`),
		})
		if len(entries) != 0 {
			t.Fatalf("navigation links fabricated listing: %s -> %+v", body, entries)
		}
	}
	// Positive controls: two distinct listed files flag,
	// including with download query strings.
	for _, body := range []string{
		parent + `<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a>`,
		parent + `<a href="a.zip?dl=1">a.zip</a><a href="b.zip?dl=1">b.zip</a>`,
	} {
		entries := Analyze([]models.Exchange{
			page(`<html><body>` + body + `</body></html>`),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictParentLink {
			t.Fatalf("genuine parent listing missed: %s -> %+v", body, entries)
		}
	}
}

func TestReview20261228H3AndNoscript(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page(`<html><body><h3>Index of /backups</h3></body></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed ||
		!strings.Contains(strings.Join(entries[0].Markers, ","), "h3-index-of") {
		t.Fatalf("h3 listing heading missed: %+v", entries)
	}
	if d := entries[0].Detail(); !strings.Contains(d, "h3-index-of") {
		t.Fatalf("detail dropped h3 marker: %q", d)
	}
	// Inert control: noscript content (scripting enabled)
	// is not a served listing heading.
	for _, body := range []string{
		`<html><body><noscript><h1>Index of /backups</h1></noscript><p>hi</p></body></html>`,
		`<html><head><noscript><title>Index of /backups</title></noscript></head><body>hi</body></html>`,
		`<html><body><h3>Welcome to our downloads</h3></body></html>`,
	} {
		if entries := Analyze([]models.Exchange{page(body)}); len(entries) != 0 {
			t.Fatalf("inert/lookalike body fabricated listing: %s -> %+v", body, entries)
		}
	}
}

func TestReview20261228IdentityCaseTwin(t *testing.T) {
	a := page(apacheListing)
	a.IdentityLabel = "Alice"
	b := page(apacheListing)
	b.IdentityLabel = "alice"
	entries := Analyze([]models.Exchange{a, b})
	if len(entries) != 1 || len(entries[0].Identities) != 1 {
		t.Fatalf("identity case twin split: %+v", entries)
	}
	// Positive control: genuine served entry renders.
	e := Entry{Verdict: VerdictServed, Method: "GET", Template: "/backups",
		Hits: 2, Identities: []string{"alice"}, Statuses: []int{200},
		Markers: []string{"title-index-of"}}
	if d := e.Detail(); !strings.Contains(d, "serves a directory listing") {
		t.Fatalf("genuine detail broken: %q", d)
	}
}
