package replay

// Echo review (2026-12-23), adversarial pass over the
// lane-B credential scrub and carry allowlist. Lane B
// scrubbed the literal and base64 spellings of B's
// credential and kept recorded values off non-allowlisted
// names, but an echoing app rarely returns a credential
// verbatim: it HTML-escapes it into a page, percent- or
// unicode-escapes it into JSON/a redirect, hex-encodes
// it into a debug field, or folds its case. And an
// allowlisted name (Accept, X-Api-Version, ...) carrying
// A's bare credential as its whole value rode straight
// into B's replay, where an echo of it would fake a
// proof. These tests pin both classes shut.

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const echoReviewSecret = "Bob&<Live>\"Cred'9f27/x"

// Every allowlisted name carrying A's bare credential (or
// smuggling it in a parameter) stays behind; values that
// fit each header's own grammar still carry.
func TestEchoReviewCarryAllowlistValueGrammar(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	e := NewEngine(Options{MinInterval: -1})
	bob := models.Identity{Label: "bob"}

	smuggled := []models.HeaderRecord{
		{Name: "Accept", Present: true, Value: "alice-live-credential-77"},
		{Name: "Accept-Language", Present: true, Value: "alice-live-credential-77"},
		{Name: "Accept-Charset", Present: true, Value: "alice-live-credential-77"},
		{Name: "Content-Type", Present: true, Value: "alice-live-credential-77"},
		{Name: "Content-Language", Present: true, Value: "alice-live-credential-77"},
		{Name: "Api-Version", Present: true, Value: "alice-live-credential-77"},
		{Name: "Accept-Version", Present: true, Value: "alice-live-credential-77"},
		{Name: "X-Api-Version", Present: true, Value: "alice-live-credential-77"},
		{Name: "X-Version", Present: true, Value: "alice-live-credential-77"},
		{Name: "X-Client-Version", Present: true, Value: "alice-live-credential-77"},
		{Name: "Access-Control-Request-Method", Present: true, Value: "alice-live-credential-77"},
		// Token-shaped but not a method / media type /
		// language tag.
		{Name: "Access-Control-Request-Method", Present: true, Value: "alice-live"},
		{Name: "Accept", Present: true, Value: "alice-credential/json"},
		{Name: "Accept-Language", Present: true, Value: "english-US"},
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
		RequestHeaders: smuggled,
	}, bob); err != nil {
		t.Fatal(err)
	}
	for _, h := range smuggled {
		if v := got.Get(h.Name); v != "" {
			t.Errorf("%s carried a bare credential value: %q", h.Name, v)
		}
		if CarryableHeaderValue(h.Name, h.Value) {
			t.Errorf("CarryableHeaderValue(%q, bare credential) = true", h.Name)
		}
	}

	// Parameter smuggling under a well-formed media type.
	for _, v := range []string{
		`application/json; profile="alice-live-credential-77"`,
		"application/json; note=alice-live-credential-77",
		"text/html; charset=alice-live-credential-77",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Present: true, Value: v},
			},
		}, bob); err != nil {
			t.Fatal(err)
		}
		if ct := got.Get("Content-Type"); ct != "" {
			t.Errorf("Content-Type %q carried, want dropped", ct)
		}
	}

	legit := []models.HeaderRecord{
		{Name: "Accept", Present: true, Value: "application/json, text/html;q=0.9, */*;q=0.1"},
		{Name: "Accept-Language", Present: true, Value: "en-US,en;q=0.9"},
		{Name: "Accept-Charset", Present: true, Value: "utf-8, iso-8859-1;q=0.5"},
		{Name: "Content-Type", Present: true, Value: "application/json; charset=utf-8"},
		{Name: "Content-Language", Present: true, Value: "en, fr"},
		{Name: "Api-Version", Present: true, Value: "2024-06-01"},
		{Name: "Accept-Version", Present: true, Value: "v2"},
		{Name: "X-Api-Version", Present: true, Value: "2026-12"},
		{Name: "X-Version", Present: true, Value: "1.2.3"},
		{Name: "X-Client-Version", Present: true, Value: "1.2.3-beta.1"},
		{Name: "Access-Control-Request-Method", Present: true, Value: "POST"},
		{Name: "Access-Control-Request-Headers", Present: true, Value: "x-custom-header, content-type"},
	}
	if _, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
		RequestHeaders: legit,
	}, bob); err != nil {
		t.Fatal(err)
	}
	for _, h := range legit {
		if v := got.Get(h.Name); v != h.Value {
			t.Errorf("legit %s dropped or mangled: got %q want %q", h.Name, v, h.Value)
		}
		if !CarryableHeaderValue(h.Name, h.Value) {
			t.Errorf("CarryableHeaderValue(%q, %q) = false", h.Name, h.Value)
		}
	}

	// A multipart boundary is part of the recorded body
	// being replayed anyway; it must keep carrying —
	// but only when it actually delimits that body. A
	// boundary appearing nowhere in the body is an
	// arbitrary string riding an allowlisted name.
	boundary := "multipart/form-data; boundary=----WebKitFormBoundary7MA4YWxkTrZu0gW"
	if !CarryableHeaderValue("Content-Type", boundary) {
		t.Errorf("multipart boundary content type refused")
	}
	for name, body := range map[string]string{
		"in body":     "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n\r\nx\r\n",
		"not in body": "ordinary body",
	} {
		if _, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
			RequestBody: body,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Present: true, Value: boundary},
			},
		}, bob); err != nil {
			t.Fatal(err)
		}
		if name == "in body" && got.Get("Content-Type") != boundary {
			t.Errorf("boundary in body dropped: %q", got.Get("Content-Type"))
		}
		if name == "not in body" && got.Get("Content-Type") != "" {
			t.Errorf("boundary not in body carried: %q", got.Get("Content-Type"))
		}
	}
}

// Encoded/folded echoes of B's credential are scrubbed
// from the trace and the allowlisted exchange headers,
// not only the literal and base64 spellings.
func TestEchoReviewEncodedCredentialEcho(t *testing.T) {
	secret := echoReviewSecret
	pctAll := ""
	for i := 0; i < len(secret); i++ {
		pctAll += fmt.Sprintf("%%%02X", secret[i])
	}
	uni := ""
	for _, r := range secret {
		uni += fmt.Sprintf("\\u%04x", r)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	echoes := map[string]string{
		"lower":       strings.ToLower(secret),
		"upper":       strings.ToUpper(secret),
		"hex":         hex.EncodeToString([]byte(secret)),
		"hexUpper":    strings.ToUpper(hex.EncodeToString([]byte(secret))),
		"html":        "Bob&amp;&lt;Live&gt;&quot;Cred&#39;9f27/x",
		"htmlNumeric": "Bob&#38;&#60;Live&#62;&#34;Cred&#39;9f27&#47;x",
		"pctAll":      pctAll,
		"pctMixed":    "%42ob%26%3CLive%3E%22Cred%279f27%2Fx",
		"pctDouble":   strings.ReplaceAll(url.QueryEscape(secret), "%", "%25"),
		"jsonUnicode": uni,
		"jsonSlash":   strings.ReplaceAll(secret, "/", `\/`),
		"quotedPrint": "Bob=26=3CLive=3E=22Cred=279f27/x",
		"b64Wrapped":  b64[:12] + "\n" + b64[12:],
		// The app encodes a whole payload carrying the
		// credential, not the credential alone.
		"b64Mid": base64.StdEncoding.EncodeToString([]byte(`{"echo":"` + secret + `"}`)),
		"hexMid": hex.EncodeToString([]byte(`{"echo":"` + secret + `"}`)),
	}
	var body strings.Builder
	body.WriteString(`{"note":"ordinary readable text"`)
	for name, echo := range echoes {
		fmt.Fprintf(&body, `,%q:%q`, name, echo)
	}
	body.WriteString("}")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+hex.EncodeToString([]byte(secret))+`"`)
		w.Header().Set("X-Echo", pctAll)
		w.Header().Set("Location", "/landing?state="+pctAll)
		w.WriteHeader(http.StatusFound)
		fmt.Fprint(w, body.String())
	}))
	defer srv.Close()

	e := NewEngine(Options{MinInterval: -1})
	res, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
	}, models.Identity{
		Label:       "bob",
		AuthHeaders: map[string]string{"Authorization": "Bearer " + secret},
	})
	if err != nil {
		t.Fatal(err)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	for name, echo := range echoes {
		if strings.Contains(trace, echo) {
			t.Errorf("%s echo survives in trace: %s", name, trace)
		}
	}
	if strings.Contains(trace, secret) {
		t.Errorf("literal secret survives in trace: %s", trace)
	}
	if !strings.Contains(trace, "ordinary readable text") {
		t.Errorf("benign body text mangled: %s", trace)
	}
	for _, h := range res.Exchange.ResponseHeaders {
		if strings.Contains(h.Value, hex.EncodeToString([]byte(secret))) {
			t.Errorf("exchange header %s leaks hex echo: %q", h.Name, h.Value)
		}
	}
}

// The credential parts an app actually echoes bare — a
// short Bearer token, the password half of a Basic
// credential in any scheme spelling, a quoted cookie
// value, a JWT segment, a Digest response, the secret
// half of a joined API key — are derived and scrubbed.
func TestEchoReviewDerivedSecretEcho(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("bob:hunter2pass99"))
	cases := []struct {
		name string
		id   models.Identity
		echo string
	}{
		{"short bearer", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "Bearer abc12"}}, "abc12"},
		{"lowercase basic", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "basic " + basic}}, "hunter2pass99"},
		{"tab basic", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "Basic\t" + basic}}, "hunter2pass99"},
		{"quoted cookie", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Cookie": `sess="quoted-cookie-42"; theme=dark`}}, "quoted-cookie-42"},
		{"jwt segment", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": "Bearer aaaabbbb.ccccdddd.eeeesignature99"}}, "eeeesignature99"},
		{"digest response", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"Authorization": `Digest username="bob", response="0123456789abcdef99", nonce="noncevalue99"`}},
			"0123456789abcdef99"},
		{"colon joined key", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"X-Api-Key": "keyid99:secretpart99"}}, "secretpart99"},
		{"equals joined key", models.Identity{Label: "bob", AuthHeaders: map[string]string{
			"X-Api-Key": "keyid99=secretpart99"}}, "secretpart99"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, `{"echo":%q}`, tc.echo)
		}))
		e := NewEngine(Options{MinInterval: -1})
		res, err := e.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
		}, tc.id)
		srv.Close()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if strings.Contains(res.Trace.ResponseBody, tc.echo) {
			t.Errorf("%s: bare echo %q survives in trace body %q",
				tc.name, tc.echo, res.Trace.ResponseBody)
		}
	}
}

// Credential-shaped text with no known literal to key on
// (A's credential in a debug body) is scrubbed in its
// spaced, dotted, encoded-name and container spellings.
func TestEchoReviewShapeScrubSpellings(t *testing.T) {
	secret := "shape-secret-99"
	body := strings.Join([]string{
		"token = " + secret,
		"token= " + secret,
		"session.id=" + secret,
		`"api key": "` + secret + `"`,
		`<token value="` + secret + `"/>`,
		"Bearer abc!" + secret,
		"tok%65n=" + secret,
		"token%3D" + secret,
		`{"token": {"nested": "` + secret + `"}}`,
		`{"credentials": ["` + secret + `"]}`,
		"page=2 author: someone ordinary",
	}, "\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug", "token = "+secret)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	e := NewEngine(Options{MinInterval: -1})
	res, err := e.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: srv.URL + "/notes/1",
	}, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	trace := fmt.Sprintf("%+v", res.Trace)
	if strings.Contains(trace, secret) {
		t.Errorf("shape-shaped secret survives in trace: %s", trace)
	}
	if !strings.Contains(trace, "page=2") || !strings.Contains(trace, "ordinary") {
		t.Errorf("benign trace text mangled: %s", trace)
	}
}
