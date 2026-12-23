package matrixreport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canaryfile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/findingstore"
)

const probeMarker = "b0la-canary-0123456789abcdef0123456789abcdef"

func TestProbeCanaryfile(t *testing.T) {
	dir := t.TempDir()
	// variant marker in path, error echo?
	upper := strings.ToUpper(probeMarker)
	p := filepath.Join(dir, upper, "marker.txt")
	// create file so non-force Write errors ErrExists echoing path
	os.MkdirAll(filepath.Dir(p), 0o700)
	os.WriteFile(p, []byte(probeMarker+"\n"), 0o600)
	err := canaryfile.Write(p, probeMarker, false)
	t.Logf("upper-variant path err: %v leak=%v", err, err != nil && strings.Contains(err.Error(), upper))
	// percent-encoded marker in path
	enc := "%62%30%6c%61-canary-0123456789abcdef0123456789abcdef"
	p2 := filepath.Join(dir, enc)
	os.WriteFile(p2, []byte("x"), 0o600)
	err = canaryfile.Write(p2, probeMarker, false)
	t.Logf("pct-encoded path err: %v leak=%v", err, err != nil && strings.Contains(err.Error(), enc))
	// CheckPermissions echo
	_, msg := canaryfile.CheckPermissions(filepath.Join(dir, upper, "nope"))
	t.Logf("checkperm msg leak=%v msg=%s", strings.Contains(msg, upper), msg)
	// symlinked ancestor
	real := filepath.Join(dir, "real")
	os.MkdirAll(real, 0o700)
	link := filepath.Join(dir, "link")
	os.Symlink(real, link)
	p3 := filepath.Join(link, "sub", "marker.txt")
	err = canaryfile.Write(p3, probeMarker, false)
	_, statErr := os.Stat(filepath.Join(real, "sub", "marker.txt"))
	t.Logf("symlink ancestor write err=%v createdInTarget=%v", err, statErr == nil)
	got, err := canaryfile.Read(p3)
	t.Logf("symlink ancestor read got=%q err=%v", got, err)
	_ = canary.Hash
}

func TestProbeMatrix(t *testing.T) {
	cases := []string{
		"Basic dXNlcjpwYXNz", // user:pass, letters only
		"sessionToken=supersecretvalue123",
		"pwd=hunter2hunter2",
		"csrfToken=abc123secret",
		"GET /cb?apiKey=SECRETKEYVALUE1 HTTP/1.1",
		"GET /cb?session_id=SECRETSESSION1 HTTP/1.1",
		"GET /cb?accessToken=SECRETTOKEN99 HTTP/1.1",
		"key sk_live_51H7exampleSECRETvalue",
		"key AIzaSyD1234567890abcdefghijklmnopqrstu",
		"marker b0la-canary-01234567 89abcdef0123456789abcdef",
		"marker ｂ０ｌａ-ｃａｎａｒｙ-０１２３４５６７８９ａｂｃｄｅｆ０１２３４５６７８９ａｂｃｄｅｆ",
		"marker b0la\u200b-canary-0123456789abcdef0123456789abcdef",
		"passwordHash=$2b$12$abcdefghijklmnopqrstuv",
		"credentials: hunter2secret",
		"auth=supersecretvalue",
		"GET /x?client_secret=SECRETCLIENT1",
		"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart",
	}
	for _, c := range cases {
		out := Markdown([]Row{{Name: "n", Method: "GET", Verdict: "NOT_CONFIRMED", Detail: c, CleanupVerified: true}}, "o", "a")
		// extract detail cell roughly: check secret fragments
		t.Logf("IN %q\n   scrubbed=%q", c, scrubText(c))
		_ = out
	}
	// HTML Rule parity
	row := Row{Name: "n", Method: "GET", Verdict: "CONFIRMED", Class: "object_read", Reportable: true, Rule: "RULE-TEXT-XYZ", Detail: "d", CleanupVerified: true}
	t.Logf("md has rule=%v html has rule=%v", strings.Contains(Markdown([]Row{row}, "o", "a"), "RULE-TEXT-XYZ"),
		strings.Contains(HTML([]Row{row}, "o", "a"), "RULE-TEXT-XYZ"))
	// underscore emphasis
	t.Logf("underscore inline=%q", inline("_italic_ and __bold__"))
	// ParseRows shapes
	for _, s := range []string{`[null]`, `[{"name":"a","name":"b"}]`, `[{"name":"a","bogus":1}]`, `[{"Name":"a"}]`, `[{"verdict":"CONFIRMED","reportable":true,"class":"totally_unknown"}]`} {
		rows, err := ParseRows([]byte(s))
		t.Logf("parse %s -> %+v err=%v counts=%+v", s, rows, err, countRows(rows))
	}
}

func TestProbeFindingstore(t *testing.T) {
	base := findingstore.Finding{Title: "t", Class: "object_read", OwnerLabel: "alice", AccessedAs: "bob", Method: "GET", URL: "https://api.example.com/users/123", Reportable: true}
	// distinct collisions?
	pairs := [][2]findingstore.Finding{}
	mk := func(mut func(*findingstore.Finding)) findingstore.Finding { f := base; mut(&f); return f }
	pairs = append(pairs,
		[2]findingstore.Finding{mk(func(f *findingstore.Finding) { f.OwnerLabel = "password=alpha123" }), mk(func(f *findingstore.Finding) { f.OwnerLabel = "password=beta456" })},
		[2]findingstore.Finding{mk(func(f *findingstore.Finding) { f.OwnerLabel = "caf\u00e9" }), mk(func(f *findingstore.Finding) { f.OwnerLabel = "cafe\u0301" })},
		[2]findingstore.Finding{mk(func(f *findingstore.Finding) { f.URL = "https://api.example.com/oauth2callbackhandlerx/1" }), mk(func(f *findingstore.Finding) { f.URL = "https://api.example.com/oauth2callbackhandlery/1" })},
		[2]findingstore.Finding{mk(func(f *findingstore.Finding) { f.URL = "https://münchen.example/users/1" }), mk(func(f *findingstore.Finding) { f.URL = "https://xn--mnchen-3ya.example/users/1" })},
		[2]findingstore.Finding{mk(func(f *findingstore.Finding) { f.Method = "G ET" }), base},
		[2]findingstore.Finding{mk(func(f *findingstore.Finding) { f.URL = "https://api.example.com/users/123?x=1" }), mk(func(f *findingstore.Finding) { f.URL = "https://api.example.com/users/999?y=2" })},
	)
	for i, p := range pairs {
		t.Logf("pair%d sameFP=%v tplA=%q tplB=%q", i, findingstore.Fingerprint(p[0]) == findingstore.Fingerprint(p[1]),
			findingstore.TemplateURL(p[0].URL), findingstore.TemplateURL(p[1].URL))
	}
	// nil store save
	var nilStore *findingstore.Store
	data, err := nilStore.Save()
	t.Logf("nil Save data=%s err=%v", data, err)
	// huge URL add + save
	s := findingstore.New()
	huge := base
	huge.URL = "https://api.example.com/" + strings.Repeat("a", 1<<20)
	t.Logf("huge Add=%v len=%d", s.Add(huge), s.Len())
	_, err = s.Save()
	t.Logf("huge Save err=%v", err)
	// fingerprint invariance: Add, All, Has(original), Save/Load/Has
	urls := []string{
		"https://user:pass@api.example.com:443/users/123;jsessionid=abc?token=x#frag",
		"https://api.example.com/users/%31%32%33",
		"https://api.example.com/files/123.pdf",
		"https://api.example.com/a/../users/123",
		"api.example.com/users/123",
		"//api.example.com/users/123",
		"https:\\\\api.example.com\\users\\123",
		"https://api.example.com/users/alice@example.com",
		"https://api.example.com/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3AAAAA",
		"https://api.example.com/users/" + probeMarker,
		"https://api.example.com/users/" + strings.ToUpper(probeMarker),
		"https://api.example.com/x?y=" + probeMarker,
		"/users/123",
		"users/123",
		"./users/123",
		"../users/123",
		"https://api.example.com/users/123/",
		"https://api.example.com//users//123",
		"https://api.example.com/users/%2e%2e/admin/123",
		"https://api.example.com/api_key=SECRETVALUE123/users/123",
		"https://api.example.com/users/123;token=SECRETVALUE123",
		"custom:users/123",
		"mailto:alice@example.com",
		"https://[0:0:0:0:0:0:0:1]/users/123",
		"https://api.example.com./users/123",
		"https://api.example.com:0443/users/123",
		"https://api.example.com/users/{userId}",
		"https://api.example.com/users/:userId",
		"https://api.example.com/2026-12-23/users/123",
		"https://api.example.com/users/ord_12345",
		"https://api.example.com/users/0123456789abcdef0123456789abcdef",
		"https://api.example.com/users/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"https://api.example.com/%75sers/123",
		"https://api.example.com/users/123%2f456",
		"https://api.example.com/users/a%20b",
		"https://api.example.com/users/a b",
	}
	for _, u := range urls {
		f := base
		f.URL = u
		st := findingstore.New()
		added := st.Add(f)
		all := st.All()
		storedURL := ""
		if len(all) > 0 {
			storedURL = all[0].URL
		}
		saved, serr := st.Save()
		st2 := findingstore.New()
		lerr := st2.Load(saved)
		t.Logf("url %q added=%v tpl=%q stored=%q tplStored=%q hasOrigAfterLoad=%v saveErr=%v loadErr=%v",
			u, added, findingstore.TemplateURL(u), storedURL, findingstore.TemplateURL(storedURL), st2.Has(f), serr, lerr)
	}
}
