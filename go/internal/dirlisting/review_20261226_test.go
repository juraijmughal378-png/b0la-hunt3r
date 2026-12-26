package dirlisting

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-7 review (2026-12-26): disguised method/heading/
// label spellings must judge like the plain ones,
// identity twins aggregate, and hand-built Detail must
// scrub everything it prints.

func TestReviewDisguisedMethodAndHeading(t *testing.T) {
	for _, method := range []string{"𝐆𝐄𝐓", "ＧＥＴ", "ᴳᴱᵀ"} {
		ex := page(apacheListing)
		ex.Method = method
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed ||
			entries[0].Method != "GET" {
			t.Fatalf("method %q evaded: %+v", method, entries)
		}
	}
	for _, body := range []string{
		`<html><head><title>𝐈𝐧𝐝𝐞𝐱 of /backups</title></head><body>files</body></html>`,
		`<html><head><title>Ｉndex of /backups</title></head><body>files</body></html>`,
		"<html><head><title>In\u0301dex of /backups</title></head><body>files</body></html>",
		`<html><body><a href="../">𝐏𝐚𝐫𝐞𝐧𝐭 𝐃𝐢𝐫𝐞𝐜𝐭𝐨𝐫𝐲</a>` +
			`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a></body></html>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if len(entries) != 1 {
			t.Fatalf("body %.50s evaded: %+v", body, entries)
		}
	}
	// Positive control: a normal page stays quiet.
	entries := Analyze([]models.Exchange{
		page(`<html><head><title>Home</title></head><body>welcome</body></html>`),
	})
	if len(entries) != 0 {
		t.Fatalf("normal page fabricated listing: %+v", entries)
	}
}

func TestReviewIdentityTwinAndTemplateIDs(t *testing.T) {
	a := page(apacheListing)
	a.URL = "https://app.example.test/users/usr_41/"
	b := page(apacheListing)
	b.URL = "https://app.example.test/users/usr_42/"
	b.IdentityLabel = "ᴀlice"
	c := page(apacheListing)
	c.URL = "https://app.example.test/users/usr_43/"
	c.IdentityLabel = "whsec_" + strings.Repeat("z", 24)
	entries := Analyze([]models.Exchange{a, b, c})
	if len(entries) != 1 {
		t.Fatalf("entries split: %+v", entries)
	}
	if strings.Contains(entries[0].Template, "usr_4") {
		t.Fatalf("template leaked ID segment: %s", entries[0].Template)
	}
	joined := strings.Join(entries[0].Identities, ",")
	if strings.Contains(joined, "whsec") {
		t.Fatalf("whsec label leaked: %v", entries[0].Identities)
	}
	alice := 0
	for _, id := range entries[0].Identities {
		if strings.EqualFold(id, "alice") {
			alice++
		}
	}
	if alice != 1 {
		t.Fatalf("identity twin split: %v", entries[0].Identities)
	}
}

func TestReviewDetailHandBuiltScrub(t *testing.T) {
	secret := "whsec_" + strings.Repeat("z", 24)
	e := Entry{
		Verdict: "bogus_verdict", Method: secret,
		Template: "/x/" + secret, Hits: -2,
		Identities: []string{secret, "alice", "alice"},
		Statuses:   []int{200, 200, 999},
		Markers:    []string{secret},
	}
	d := e.Detail()
	if strings.Contains(d, "whsec") {
		t.Fatalf("detail leaked secret: %q", d)
	}
	if strings.Contains(d, "Parent Directory") {
		t.Fatalf("unknown verdict fabricated parent-link claim: %q", d)
	}
	if strings.Contains(d, "-2") || strings.Contains(d, "999") {
		t.Fatalf("detail inflated counts/statuses: %q", d)
	}
	if strings.Count(d, "alice") != 1 {
		t.Fatalf("detail duplicated identity: %q", d)
	}
	// Positive control: a genuine served entry renders.
	e = Entry{Verdict: VerdictServed, Method: "GET", Template: "/backups",
		Hits: 2, Identities: []string{"alice"}, Statuses: []int{200},
		Markers: []string{"title-index-of"}}
	if d = e.Detail(); !strings.Contains(d, "serves a directory listing") ||
		!strings.Contains(d, "title-index-of") {
		t.Fatalf("genuine detail broken: %q", d)
	}
}
