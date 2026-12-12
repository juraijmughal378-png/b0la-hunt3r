package websocket

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestPlaintextWS(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "ws://chat.example.test/ws", 101),
	}))
	if e.Verdict != VerdictPlaintextWS {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Endpoint != "ws://chat.example.test/ws" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestLoopbackWSNotPlaintextFlagged(t *testing.T) {
	for _, rawURL := range []string{
		"ws://localhost:3000/ws",
		"ws://127.0.0.1:3000/ws",
		"ws://127.0.0.2:3000/ws",
		"ws://[::1]:3000/ws",
		"ws://dev.localhost/ws",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", rawURL, 101)}))
		if e.Verdict == VerdictPlaintextWS {
			t.Fatalf("%s flagged plaintext: %+v", rawURL, e)
		}
		if e.Verdict != VerdictServed {
			t.Fatalf("%s verdict = %s", rawURL, e.Verdict)
		}
	}
}

func TestTokenInURLNameOnlyNeverValue(t *testing.T) {
	const secret = "s3cr3t-token-value-12345"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws?access_token="+secret+"&room=general", 101),
	}))
	if e.Verdict != VerdictTokenInURL {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.TokenParams, []string{"access_token"}) {
		t.Fatalf("token params = %v", e.TokenParams)
	}
	// The value must not survive anywhere on the entry:
	// not in the endpoint (the subject), not in Detail.
	if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Endpoint, "access_token") {
		t.Fatalf("endpoint leaks query: %s", e.Endpoint)
	}
	if detail := e.Detail(); strings.Contains(detail, secret) {
		t.Fatalf("detail leaks token value: %s", detail)
	} else if !strings.Contains(detail, "access_token") {
		t.Fatalf("detail should name the parameter: %s", detail)
	}
}

func TestSensitiveParamNameVariants(t *testing.T) {
	for _, name := range []string{
		"token", "access_token", "accessToken", "auth", "auth_token",
		"jwt", "session", "session_id", "api_key", "apiKey",
		"refresh_token", "Authorization",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "wss://chat.example.test/ws?"+name+"=value", 101),
		}))
		if e.Verdict != VerdictTokenInURL {
			t.Fatalf("param %s verdict = %s", name, e.Verdict)
		}
	}
	// Benign parameters do not flag.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/socket.io/?EIO=4&transport=polling&sid=abc123", 200),
	}))
	if e.Verdict != VerdictServed || len(e.TokenParams) != 0 {
		t.Fatalf("benign params entry = %+v", e)
	}
}

func TestPlaintextOutranksTokenButKeepsParamNames(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "ws://chat.example.test/ws?token=abc123", 101),
	}))
	if e.Verdict != VerdictPlaintextWS {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.TokenParams, []string{"token"}) {
		t.Fatalf("token params = %v", e.TokenParams)
	}
	if detail := e.Detail(); !strings.Contains(detail, "token") || strings.Contains(detail, "abc123") {
		t.Fatalf("detail = %s", detail)
	}
}

func TestCrossIdentityServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws", 101),
		ex("bob", "GET", "wss://chat.example.test/ws", 200),
	}))
	if e.Verdict != VerdictCrossIdentityServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.ServedTo, []string{"alice", "bob"}) {
		t.Fatalf("served to = %v", e.ServedTo)
	}
	if !strings.Contains(e.Detail(), "signal only") {
		t.Fatalf("detail must stay a signal, not a finding: %s", e.Detail())
	}
}

func TestCrossIdentityNeedsBothServed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws", 101),
		ex("bob", "GET", "wss://chat.example.test/ws", 403),
	}))
	if e.Verdict != VerdictServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.ServedTo, []string{"alice"}) ||
		!reflect.DeepEqual(e.Statuses, []int{101, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestServedSingleIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://chat.example.test/socket.io/?EIO=4&transport=websocket", 101),
		ex("alice", "GET", "https://chat.example.test/socket.io/?EIO=4&transport=polling", 200),
	}))
	if e.Verdict != VerdictServed || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
	if e.Endpoint != "https://chat.example.test/socket.io" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
}

func TestRefusedOnly(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws", 401),
		ex("bob", "GET", "wss://chat.example.test/ws", 403),
	}))
	if e.Verdict != VerdictRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Statuses, []int{401, 403}) || len(e.ServedTo) != 0 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestInconclusiveStatuses(t *testing.T) {
	for _, status := range []int{0, 302, 404, 426, 500} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "wss://chat.example.test/ws", status),
		}))
		if e.Verdict != VerdictInconclusive {
			t.Fatalf("status %d verdict = %s", status, e.Verdict)
		}
	}
	// A refusal mixed with another failure is not "only refused".
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://chat.example.test/ws", 403),
		ex("alice", "GET", "wss://chat.example.test/ws", 404),
	}))
	if e.Verdict != VerdictInconclusive {
		t.Fatalf("mixed verdict = %s", e.Verdict)
	}
}

func TestHTTPSocketPathsDetected(t *testing.T) {
	for _, path := range []string{
		"/ws", "/api/ws", "/ws/chat", "/websocket", "/api/websocket/42",
		"/socket.io/", "/sockjs/123/abc/websocket", "/cable",
		"/hub", "/hubs/chat", "/WS",
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://chat.example.test"+path, 200),
		}))
		if e.Verdict != VerdictServed {
			t.Fatalf("path %s verdict = %s", path, e.Verdict)
		}
	}
}

func TestUpgrade101DetectedOnAnyPath(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://chat.example.test/realtime", 101),
	}))
	if e.Verdict != VerdictServed || e.Endpoint != "https://chat.example.test/realtime" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestNonWebSocketTrafficIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/users/42", 200),
		ex("alice", "POST", "https://api.example.test/login?token=abc123", 200),
		ex("alice", "POST", "https://chat.example.test/ws", 200),                    // socket path, but not GET and no 101
		ex("alice", "GET", "https://chat.example.test/socket.io/socket.io.js", 200), // client script
		ex("alice", "GET", "https://chat.example.test/github", 200),                 // "hub" only as a substring
		ex("alice", "GET", "ftp://chat.example.test/ws", 200),                       // other scheme
		ex("alice", "GET", "/ws", 101),                                              // relative: no scheme/host to group by
		ex("alice", "GET", "://not a url", 101),                                     // malformed
		ex("alice", "GET", "", 0),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGroupingAndDedup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "GET", "wss://CHAT.example.test/ws/42?token=aaa", 101),
		ex("alice", "GET", "wss://chat.example.test/ws/7?token=bbb", 101),
		ex("alice", "GET", "wss://chat.example.test/ws/550e8400-e29b-41d4-a716-446655440000/", 403),
		ex("bob", "GET", "wss://chat.example.test/ws/42?token=aaa", 101),
	}))
	if e.Endpoint != "wss://chat.example.test/ws/{id}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if e.Hits != 4 {
		t.Fatalf("hits = %d", e.Hits)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.ServedTo, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{101, 403}) ||
		!reflect.DeepEqual(e.TokenParams, []string{"token"}) {
		t.Fatalf("entry = %+v", e)
	}
	// Token outranks cross-identity; ServedTo keeps the quieter signal.
	if e.Verdict != VerdictTokenInURL {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestUserinfoStrippedFromEndpoint(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "wss://alice:hunter2@chat.example.test/ws", 101),
	}))
	if e.Endpoint != "wss://chat.example.test/ws" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if strings.Contains(e.Detail(), "hunter2") {
		t.Fatalf("detail leaks userinfo: %s", e.Detail())
	}
}

func TestSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "wss://z.example.test/ws", 403),         // refused
		ex("alice", "GET", "wss://a.example.test/ws", 404),         // inconclusive
		ex("alice", "GET", "wss://m.example.test/ws", 101),         // served
		ex("alice", "GET", "wss://b.example.test/ws", 101),         // cross…
		ex("bob", "GET", "wss://b.example.test/ws", 101),           // …identity
		ex("alice", "GET", "wss://c.example.test/ws?jwt=abc", 101), // token
		ex("alice", "GET", "ws://d.example.test/ws", 101),          // plaintext
		ex("alice", "GET", "ws://a.example.test/ws", 101),          // plaintext, earlier endpoint
	})
	want := []struct{ verdict, endpoint string }{
		{VerdictPlaintextWS, "ws://a.example.test/ws"},
		{VerdictPlaintextWS, "ws://d.example.test/ws"},
		{VerdictTokenInURL, "wss://c.example.test/ws"},
		{VerdictCrossIdentityServed, "wss://b.example.test/ws"},
		{VerdictServed, "wss://m.example.test/ws"},
		{VerdictInconclusive, "wss://a.example.test/ws"},
		{VerdictRefused, "wss://z.example.test/ws"},
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, w := range want {
		if entries[i].Verdict != w.verdict || entries[i].Endpoint != w.endpoint {
			t.Fatalf("entries[%d] = %s %s, want %s %s",
				i, entries[i].Verdict, entries[i].Endpoint, w.verdict, w.endpoint)
		}
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailValueFreeForEveryVerdict(t *testing.T) {
	const secret = "never-print-me-98765"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "ws://a.example.test/ws?token="+secret, 101),
		ex("alice", "GET", "wss://b.example.test/ws?api_key="+secret, 101),
		ex("alice", "GET", "wss://c.example.test/ws", 101),
		ex("bob", "GET", "wss://c.example.test/ws", 101),
		ex("alice", "GET", "wss://d.example.test/ws", 101),
		ex("alice", "GET", "wss://e.example.test/ws", 426),
		ex("alice", "GET", "wss://f.example.test/ws", 403),
	})
	if len(entries) != 6 {
		t.Fatalf("entries = %+v", entries)
	}
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked in %+v / %s", e, e.Detail())
		}
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
	for _, verdict := range []string{
		VerdictPlaintextWS, VerdictTokenInURL, VerdictCrossIdentityServed,
		VerdictServed, VerdictInconclusive, VerdictRefused,
	} {
		if !seen[verdict] {
			t.Fatalf("verdict %s not exercised: %v", verdict, seen)
		}
	}
}

// Coverage hardening (2026-12-12 extra): onlyRefused
// empty and mixed-status shapes.
func TestOnlyRefusedEdges(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatal("empty statuses counted as refused")
	}
	if !onlyRefused([]int{401, 403, 401}) {
		t.Fatal("all-refused not recognised")
	}
	if onlyRefused([]int{403, 200}) {
		t.Fatal("mixed statuses counted as refused")
	}
}
