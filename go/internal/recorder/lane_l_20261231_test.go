package recorder

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane L 2026-12-31: identities already treats assertion
// headers (X-User-Id, X-Forwarded-User, impersonation) as
// principal material, but the recorder's per-request guard
// let them ride under the labelled identity — a second
// principal asserted beside the identity's own session.
func TestLaneL20261231PerRequestAssertionHeadersDropped(t *testing.T) {
	carriers := []string{
		"Auth", "X-User-Id", "X-Forwarded-User", "X-Remote-User",
		"Remote-User", "X-Authenticated-User", "X-On-Behalf-Of",
		"X-Impersonate", "X-Impersonate-User", "X-Account-Id",
		"X-Tenant-Id", "X-Actor-Id", "X-Principal-Id",
		"X_User_Id", "X-Org-Id",
	}
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range carriers {
			got[name] = r.Header.Get(name)
		}
		got["Authorization"] = r.Header.Get("Authorization")
		got["X-Extra"] = r.Header.Get("X-Extra")
		got["X-Request-Id"] = r.Header.Get("X-Request-Id")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	headers := map[string]string{"X-Extra": "1", "X-Request-Id": "req-1"}
	for _, name := range carriers {
		headers[name] = "other-principal"
	}
	rec := NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer alice-material"},
	}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", headers, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range carriers {
		if got[name] != "" {
			t.Errorf("per-request assertion header %s reached server: %q", name, got[name])
		}
	}
	if got["Authorization"] != "Bearer alice-material" {
		t.Errorf("identity auth changed: %q", got["Authorization"])
	}
	if got["X-Extra"] != "1" || got["X-Request-Id"] != "req-1" {
		t.Errorf("benign per-request headers dropped: %v", got)
	}
}

// Lane L: export scrubbing knew XML element text and plain
// YAML colon pairs, but XML attributes, CDATA, namespaces,
// HTML form value attributes, YAML block scalars and
// quoted-key / scheme-valued colon forms exported verbatim.
func TestLaneL20261231ExportScrubsXMLAndYAMLCredentialCarriers(t *testing.T) {
	secrets := []string{
		"xml-attr-secret-1", "xml-key-secret-2", "xml-cdata-secret-3",
		"xml-ns-secret-4", "yaml-block-secret-5", "yaml-session-secret-6",
		"yaml-auth-secret-7", "yaml-private-secret-8",
		"yaml-signing-secret-9", "html-form-secret-10",
		"xml-nested-secret-11",
	}
	body := `<user name="alice" password="xml-attr-secret-1" api_key='xml-key-secret-2'/>` +
		`<password><![CDATA[xml-cdata-secret-3]]></password>` +
		`<ns:access_token>xml-ns-secret-4</ns:access_token>` +
		`<credentials><value>xml-nested-secret-11</value></credentials>` +
		`<input name="password" value="html-form-secret-10">` + "\n" +
		"password: |\n  yaml-block-secret-5\nrole: admin\n" +
		"\"session\": yaml-session-secret-6\n" +
		"authorization: Token yaml-auth-secret-7\n" +
		"private_key: yaml-private-secret-8\n" +
		"signing_key: yaml-signing-secret-9\n" +
		"<name>alice</name>\n"
	path := filepath.Join(t.TempDir(), "rec.json")
	err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST",
		URL: "http://127.0.0.1/x", Status: 200,
		RequestBody: body, ResponseBody: body,
	}}, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	// Positive controls: ordinary evidence survives.
	for _, keep := range []string{"alice", "role: admin", "REDACTED"} {
		if !strings.Contains(string(raw), keep) {
			t.Errorf("export lost %q:\n%s", keep, raw)
		}
	}
}

// Lane L: a cross-host redirect hop stripped auth headers
// but a 307/308 forwarded the request body — credential
// material and planted writes — to the server-chosen host.
func TestLaneL20261231CrossHostRedirectDropsBody(t *testing.T) {
	var gotBody, gotAuth, gotCT string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotBody, gotAuth, gotCT = string(raw), r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		fmt.Fprint(w, "landed")
	}))
	defer target.Close()
	localTarget := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	var sameBody string
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bounce":
			http.Redirect(w, r, localTarget+"/landed", http.StatusTemporaryRedirect)
		case "/same":
			http.Redirect(w, r, "/landed", http.StatusTemporaryRedirect)
		default:
			raw, _ := io.ReadAll(r.Body)
			sameBody = string(raw)
			fmt.Fprint(w, "same")
		}
	}))
	defer source.Close()
	rec := NewRecorder(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer alice-material"},
	}, nil)
	if _, err := rec.Request("POST", source.URL+"/bounce",
		map[string]string{"Content-Type": "application/json"},
		`{"password":"body-secret-1"}`); err != nil {
		t.Fatal(err)
	}
	if gotBody != "" || gotAuth != "" || gotCT != "" {
		t.Errorf("cross-host hop received body %q auth %q content-type %q", gotBody, gotAuth, gotCT)
	}
	// Positive control: same-host 307 keeps the body.
	if _, err := rec.Request("POST", source.URL+"/same",
		map[string]string{"Content-Type": "application/json"},
		`{"name":"alice"}`); err != nil {
		t.Fatal(err)
	}
	if sameBody != `{"name":"alice"}` {
		t.Errorf("same-host redirect body = %q", sameBody)
	}
}

// Lane L wave 2: forwarded/routing per-request headers spoof
// the origin, scheme and client IP the server authorises on.
func TestLaneL20261231PerRequestForwardedHeadersDropped(t *testing.T) {
	carriers := []string{
		"X-Original-Host", "X-Host", "X-Forwarded-Proto",
		"X-Forwarded-Port", "X-Forwarded-Scheme", "X-Real-IP",
		"True-Client-IP", "CF-Connecting-IP", "X-Client-IP",
	}
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range carriers {
			got[name] = r.Header.Get(name)
		}
		got["X-Extra"] = r.Header.Get("X-Extra")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	headers := map[string]string{"X-Extra": "1"}
	for _, name := range carriers {
		headers[name] = "spoofed"
	}
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", headers, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range carriers {
		if got[name] != "" {
			t.Errorf("per-request forwarded header %s reached server: %q", name, got[name])
		}
	}
	if got["X-Extra"] != "1" {
		t.Errorf("benign header dropped: %q", got["X-Extra"])
	}
}

// Lane L wave 2: credential-purpose path segments beyond the
// exact list (password-reset, accept-invite, share) and an
// XML-shaped allowlisted header value exported verbatim.
func TestLaneL20261231ExportScrubsPurposePathsAndHeaderXML(t *testing.T) {
	secrets := []string{
		"path-secret-1", "path-secret-2", "path-secret-3",
		"header-xml-secret-4",
	}
	path := filepath.Join(t.TempDir(), "rec.json")
	err := DumpExchanges([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "http://127.0.0.1/password-reset/path-secret-1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "http://127.0.0.1/accept-invite/path-secret-2"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "http://127.0.0.1/share/path-secret-3"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "http://127.0.0.1/notes/7",
			ResponseHeaders: []models.HeaderRecord{{
				Name: "cache-control", Present: true,
				Value: "private, <password>header-xml-secret-4</password>",
			}}},
	}, path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "/notes/7") {
		t.Errorf("ordinary path lost:\n%s", raw)
	}
}

// Lane L wave 3: hop-by-hop per-request headers and a
// multiline multipart credential value.
func TestLaneL20261231HopByHopHeadersAndMultipartExport(t *testing.T) {
	carriers := []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "TE",
		"Trailer", "Transfer-Encoding", "Upgrade", "Expect",
	}
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range carriers {
			got[name] = r.Header.Get(name)
		}
		got["X-Extra"] = r.Header.Get("X-Extra")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	headers := map[string]string{"X-Extra": "1"}
	for _, name := range carriers {
		headers[name] = "spoofed"
	}
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", headers, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range carriers {
		if got[name] != "" {
			t.Errorf("hop-by-hop header %s reached server: %q", name, got[name])
		}
	}
	if got["X-Extra"] != "1" {
		t.Errorf("benign header dropped: %q", got["X-Extra"])
	}

	body := "--BOUNDARY\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" +
		"multipart-secret-line-1\r\nmultipart-secret-line-2\r\n" +
		"--BOUNDARY\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nalice\r\n--BOUNDARY--\r\n"
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "http://127.0.0.1/x", RequestBody: body,
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"multipart-secret-line-1", "multipart-secret-line-2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "alice") {
		t.Errorf("ordinary multipart field lost:\n%s", raw)
	}
}

// Lane L wave 4: one-time credential parameters named by
// purpose alone (reset/magic/invite/share) in a recorded
// URL exported their values.
func TestLaneL20261231ExportScrubsPurposeParams(t *testing.T) {
	secrets := []string{"param-secret-1", "param-secret-2", "param-secret-3", "param-secret-4"}
	urls := []string{
		"http://127.0.0.1/cb?reset=param-secret-1",
		"http://127.0.0.1/cb?magic=param-secret-2",
		"http://127.0.0.1/cb?invite=param-secret-3",
		"http://127.0.0.1/cb?share=param-secret-4&page=2",
	}
	var exchanges []models.Exchange
	for _, u := range urls {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "GET", Status: 200, URL: u,
		})
	}
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges(exchanges, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "page=2") {
		t.Errorf("ordinary parameter lost:\n%s", raw)
	}
}

// Lane L wave 5: bracket-nested form credential carriers
// (Rails user[password]=) exported verbatim.
func TestLaneL20261231ExportScrubsBracketFormCredentials(t *testing.T) {
	body := "user[password]=bracket-secret-1&data[api_key]=bracket-secret-2&name=alice"
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "http://127.0.0.1/x", RequestBody: body,
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"bracket-secret-1", "bracket-secret-2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "name=alice") {
		t.Errorf("ordinary field lost:\n%s", raw)
	}
}

// Lane L wave 6: percent-encoded form credential names
// (HAR param rebuilds encode brackets) exported verbatim.
func TestLaneL20261231ExportScrubsEncodedFormCredentials(t *testing.T) {
	body := "user%5Bpassword%5D=encoded-secret-1&pass%77ord=encoded-secret-2&name=alice"
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "http://127.0.0.1/x", RequestBody: body,
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"encoded-secret-1", "encoded-secret-2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "name=alice") {
		t.Errorf("ordinary field lost:\n%s", raw)
	}
}

// Lane L wave 9: bare tenant/workspace context headers.
func TestLaneL20261231PerRequestContextHeadersDropped(t *testing.T) {
	carriers := []string{"X-Tenant", "Tenant-Id", "X-Workspace", "X-Org", "Organization-Id"}
	got := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, name := range carriers {
			got[name] = r.Header.Get(name)
		}
		got["X-Extra"] = r.Header.Get("X-Extra")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()
	headers := map[string]string{"X-Extra": "1"}
	for _, name := range carriers {
		headers[name] = "other-context"
	}
	rec := NewRecorder(models.Identity{Label: "alice"}, nil)
	if _, err := rec.Request("GET", srv.URL+"/x", headers, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range carriers {
		if got[name] != "" {
			t.Errorf("context header %s reached server: %q", name, got[name])
		}
	}
	if got["X-Extra"] != "1" {
		t.Errorf("benign header dropped: %q", got["X-Extra"])
	}
}

// Lane L wave 12: meta content and password-input value
// carriers in an exported body.
func TestLaneL20261231ExportScrubsMetaAndPasswordInput(t *testing.T) {
	body := `<meta name="api_key" content="meta-secret-1">` +
		`<input type="password" name="current" value="input-secret-2">` +
		`<input value="input-secret-3" type="password">` +
		`<meta name="description" content="alice">`
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "http://127.0.0.1/x", ResponseBody: body,
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"meta-secret-1", "input-secret-2", "input-secret-3"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "alice") {
		t.Errorf("ordinary meta lost:\n%s", raw)
	}
}

// Lane L wave 15: name/value credential carrier shapes.
func TestLaneL20261231ExportScrubsNameValueCarriers(t *testing.T) {
	bodies := []string{
		`{"name":"password","value":"namevalue-secret-1"}`,
		"- name: api_key\n  value: namevalue-secret-2\n- name: role\n  value: admin\n",
	}
	var exchanges []models.Exchange
	for _, body := range bodies {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "http://127.0.0.1/x", RequestBody: body,
		})
	}
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges(exchanges, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"namevalue-secret-1", "namevalue-secret-2"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("export leaked %q", secret)
		}
	}
	if !strings.Contains(string(raw), "admin") {
		t.Errorf("ordinary name/value lost:\n%s", raw)
	}
}

// Lane L wave 16: name/value split across URL parameters.
func TestLaneL20261231ExportScrubsURLNameValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "http://127.0.0.1/cb?name=api_key&value=url-secret-1&page=2",
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "url-secret-1") {
		t.Errorf("export leaked URL name/value secret:\n%s", raw)
	}
	if !strings.Contains(string(raw), "page=2") {
		t.Errorf("ordinary parameter lost:\n%s", raw)
	}
}

// Lane L wave 20: XML entry key carrier.
func TestLaneL20261231ExportScrubsXMLEntryKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:         "http://127.0.0.1/x",
		RequestBody: `<entry key="password">entry-secret-1</entry><entry key="role">admin</entry>`,
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "entry-secret-1") {
		t.Errorf("export leaked entry secret:\n%s", raw)
	}
	if !strings.Contains(string(raw), "admin") {
		t.Errorf("ordinary entry lost:\n%s", raw)
	}
}

// Lane L wave 25: https-to-http downgrade hop drops body.
func TestLaneL20261231DowngradeRedirectDropsBody(t *testing.T) {
	var gotBody, gotAuth string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		gotBody, gotAuth = string(raw), r.Header.Get("Authorization")
		fmt.Fprint(w, "landed")
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/landed", http.StatusTemporaryRedirect)
	}))
	defer source.Close()
	client := source.Client()
	rec := NewRecorderWithClient(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": "Bearer alice-material"},
	}, nil, client)
	if _, err := rec.Request("POST", source.URL+"/bounce",
		map[string]string{"Content-Type": "application/json"},
		`{"password":"body-secret-2"}`); err != nil {
		t.Fatal(err)
	}
	if gotBody != "" || gotAuth != "" {
		t.Errorf("downgrade hop received body %q auth %q", gotBody, gotAuth)
	}
}

// Lane L wave 27: entry-key CDATA export carrier.
func TestLaneL20261231ExportScrubsXMLEntryCDATA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:         "http://127.0.0.1/x",
		RequestBody: `<entry key="password"><![CDATA[entry-cdata-secret]]></entry>`,
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "entry-cdata-secret") {
		t.Errorf("export leaked entry CDATA secret:\n%s", raw)
	}
}

// Lane L wave 31: form name/value split carrier export.
func TestLaneL20261231ExportScrubsFormNameValue(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rec.json")
	if err := DumpExchanges([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL:         "http://127.0.0.1/x",
		RequestBody: "name=api_key&value=form-secret-1&role=admin",
	}}, path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "form-secret-1") {
		t.Errorf("export leaked form name/value secret:\n%s", raw)
	}
	if !strings.Contains(string(raw), "role=admin") {
		t.Errorf("ordinary pair lost:\n%s", raw)
	}
}
