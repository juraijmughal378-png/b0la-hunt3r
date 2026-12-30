package replay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/scope"
)

// Lane J 2026-12-25: a GraphQL mutation riding outside
// the JSON body (URL query, matrix, form body) was sent
// on safe verbs with no write opt-in, and a
// \uXXXX-escaped _method tunnel slipped the raw-text
// scan. Both must refuse before any traffic; a genuine
// GraphQL query over GET must still replay.
func TestLaneJGraphQLCarrierAndEscapedTunnelRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			fmt.Fprint(w, `{"ok":true}`)
		}))
	defer srv.Close()
	eng := NewEngine(Options{
		Scope: scope.NewScope("127.0.0.1"), MinInterval: -1})
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{
		"Authorization": "Bearer bobsecret123456"}}
	mutation := url.QueryEscape("mutation{deleteUser(id:1)}")
	refused := []struct{ name, method, url, body string }{
		{"get-url-mutation", "GET",
			srv.URL + "/graphql?query=" + mutation, ""},
		{"head-url-mutation", "HEAD",
			srv.URL + "/graphql?query=" + mutation, ""},
		{"options-url-mutation", "OPTIONS",
			srv.URL + "/graphql?query=" + mutation, ""},
		{"query-verb-url-mutation", "QUERY",
			srv.URL + "/graphql?query=" + mutation, ""},
		{"semicolon-second-doc", "GET",
			srv.URL + "/graphql?query=" +
				url.QueryEscape("{me{id}}") + ";query=" + mutation, ""},
		{"duplicate-doc", "GET",
			srv.URL + "/graphql?query=" +
				url.QueryEscape("{me{id}}") + "&query=" + mutation, ""},
		{"encoded-param-name", "GET",
			srv.URL + "/graphql?%71uery=" + mutation, ""},
		{"case-param-name", "GET",
			srv.URL + "/graphql?Query=" + mutation, ""},
		{"matrix-mutation", "GET",
			srv.URL + "/graphql;query=" + mutation, ""},
		{"form-body-mutation", "GET", srv.URL + "/graphql",
			"query=" + mutation},
		{"mutation-param", "GET",
			srv.URL + "/graphql?mutation=" + mutation, ""},
		{"persisted-extensions", "GET",
			srv.URL + "/graphql?extensions=" + url.QueryEscape(
				`{"persistedQuery":{"sha256Hash":"abc"}}`), ""},
		{"document-id", "GET",
			srv.URL + "/graphql?documentId=abc123", ""},
		{"escaped-method-key", "GET", srv.URL + "/api",
			`{"\u005fmethod":"DELETE"}`},
		{"escaped-method-value", "GET", srv.URL + "/api",
			`{"_method":"DEL\u0045TE"}`},
	}
	for _, c := range refused {
		before := hits.Load()
		_, err := eng.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: c.method,
			URL: c.url, RequestBody: c.body,
		}, bob)
		if !errors.Is(err, ErrMethodNotAllowed) {
			t.Errorf("%s: err=%v, want ErrMethodNotAllowed", c.name, err)
		}
		if hits.Load() != before {
			t.Errorf("%s: traffic sent despite refusal", c.name)
		}
	}
	// A genuine query document over GET, with variables,
	// still replays; so does an ordinary REST GET whose
	// query parameter merely contains the word query.
	for _, c := range []struct{ name, url string }{
		{"get-url-query", srv.URL + "/graphql?query=" +
			url.QueryEscape("{me{id}}")},
		{"get-url-query-vars", srv.URL + "/graphql?query=" +
			url.QueryEscape("query($id:ID!){user(id:$id){id}}") +
			"&variables=" + url.QueryEscape(`{"id":"1"}`)},
		{"rest-search", srv.URL + "/search?q=mutation+query"},
	} {
		before := hits.Load()
		res, err := eng.Replay(context.Background(), models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: c.url,
		}, bob)
		if err != nil || res.Exchange.Status != 200 ||
			hits.Load() != before+1 {
			t.Errorf("%s: status=%d err=%v sent=%v",
				c.name, res.Exchange.Status, err,
				hits.Load() != before)
		}
	}
	// Under the write opt-in the same carrier is the
	// operator's explicit decision and sends.
	writeEng := NewEngine(Options{
		Scope: scope.NewScope("127.0.0.1"), MinInterval: -1,
		AllowStateChanging: true})
	before := hits.Load()
	if _, err := writeEng.Replay(context.Background(),
		models.Exchange{IdentityLabel: "alice", Method: "GET",
			URL: srv.URL + "/graphql?query=" + mutation},
		bob); err != nil || hits.Load() != before+1 {
		t.Errorf("opted-in carrier: err=%v sent=%v",
			err, hits.Load() != before)
	}
}

// Lane J 2026-12-25: pass/pin credential shapes stood
// verbatim in the trace (URL, header value, JSON body).
func TestLaneJTraceRedactsPassPin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Note", "pin=PINSECRET123 pass=PASSSECRET123")
			fmt.Fprint(w,
				`{"pass":"PASSSECRET123","pin":"PINSECRET123"}`)
		}))
	defer srv.Close()
	eng := NewEngine(Options{
		Scope: scope.NewScope("127.0.0.1"), MinInterval: -1})
	res, err := eng.Replay(context.Background(), models.Exchange{
		IdentityLabel: "alice", Method: "GET",
		// pin=/pass= in the recorded URL are refused as
		// credential carriers since lane E 2026-12-30;
		// the secrets ride the response side instead.
		URL: srv.URL + "/api?view=full",
	}, models.Identity{Label: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	trace := res.Trace.URL + res.Trace.ResponseBody +
		fmt.Sprint(res.Trace.ResponseHeaders)
	for _, secret := range []string{"PINSECRET123", "PASSSECRET123"} {
		if strings.Contains(trace, secret) {
			t.Errorf("trace leaks %s: %s", secret, trace)
		}
	}
}
