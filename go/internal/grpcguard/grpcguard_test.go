package grpcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url, Status: status}
}

func withReqCT(e models.Exchange, contentType string) models.Exchange {
	e.RequestHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: contentType},
	}
	return e
}

func withRespHeaders(e models.Exchange, headers ...models.HeaderRecord) models.Exchange {
	e.ResponseHeaders = headers
	return e
}

func verdicts(entries []Entry) map[string]bool {
	seen := map[string]bool{}
	for _, e := range entries {
		seen[e.Verdict] = true
	}
	return seen
}

func find(entries []Entry, verdict string) (Entry, bool) {
	for _, e := range entries {
		if e.Verdict == verdict {
			return e, true
		}
	}
	return Entry{}, false
}

func TestReflectionServedByPathShape(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictReflection] || !seen[VerdictMethod] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	refl, _ := find(entries, VerdictReflection)
	if !refl.Loud {
		t.Fatalf("reflection must be loud: %+v", refl)
	}
	if refl.Service != "grpc.reflection.v1.ServerReflection" || refl.RPCMethod != "ServerReflectionInfo" {
		t.Fatalf("service/method wrong: %+v", refl)
	}
	if refl.Template != "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo" {
		t.Fatalf("template wrong: %q", refl.Template)
	}
	// Loud sorts before quiet.
	if entries[0].Verdict != VerdictReflection {
		t.Fatalf("loud entry must sort first: %+v", entries)
	}
	if !strings.Contains(refl.Detail(), "full schema exposed") {
		t.Fatalf("detail wrong: %s", refl.Detail())
	}
}

func TestReflectionV1AlphaAndContentTypeDetection(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo", 200),
			"application/grpc"),
	})
	if !verdicts(entries)[VerdictReflection] {
		t.Fatalf("v1alpha reflection must flag: %+v", entries)
	}
}

func TestReflectionRefusedNotFlagged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", 403),
		ex("alice", "POST", "https://api.example.test/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", 404),
	})
	if len(entries) != 0 {
		t.Fatalf("refused reflection is evidence it is gated: %+v", entries)
	}
}

func TestReflectionWrongMethodNotReflection(t *testing.T) {
	// The reflection service with some other method name
	// is inventory, not the reflection verdict.
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/grpc.reflection.v1.ServerReflection/ListServices", 200),
			"application/grpc+proto"),
	})
	seen := verdicts(entries)
	if seen[VerdictReflection] || !seen[VerdictMethod] {
		t.Fatalf("entries=%+v", entries)
	}
}

func TestSensitiveMethodServedSingleIdentity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/DeleteUser", 200),
	})
	seen := verdicts(entries)
	if !seen[VerdictSensitive] || !seen[VerdictMethod] || len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	sens, _ := find(entries, VerdictSensitive)
	if !sens.Loud || sens.Keyword != "delete" {
		t.Fatalf("sensitive entry wrong: %+v", sens)
	}
	if strings.Contains(sens.Detail(), "multiple identities") {
		t.Fatalf("single identity must not claim cross-identity: %s", sens.Detail())
	}
}

func TestSensitiveMethodCrossIdentity(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/shop.v1.AdminService/ExportAllUsers", 200),
		ex("bob", "POST", "https://api.example.test/shop.v1.AdminService/ExportAllUsers", 200),
		ex("bob", "POST", "https://api.example.test/shop.v1.AdminService/ExportAllUsers", 200),
	})
	sens, ok := find(entries, VerdictSensitive)
	if !ok {
		t.Fatalf("entries=%+v", entries)
	}
	// Keyword matching is on the method name only:
	// ExportAllUsers matches export; the AdminService
	// service name does not count.
	if sens.Keyword != "export" {
		t.Fatalf("keyword=%q, want export", sens.Keyword)
	}
	if sens.Hits != 3 || len(sens.Identities) != 2 {
		t.Fatalf("hits/identities wrong: %+v", sens)
	}
	if sens.Identities[0] != "alice" || sens.Identities[1] != "bob" {
		t.Fatalf("identities not sorted: %+v", sens.Identities)
	}
	if !strings.Contains(sens.Detail(), "multiple identities") {
		t.Fatalf("cross-identity must be noted: %s", sens.Detail())
	}
}

func TestSensitiveKeywordsCaseInsensitive(t *testing.T) {
	for _, method := range []string{
		"AdminPanel", "deleteuser", "RemoveAccount", "EXPORTDATA",
		"DumpDatabase", "BackupNow", "ImpersonateUser", "GrantRole",
		"RevokeToken", "ResetPassword",
	} {
		entries := Analyze([]models.Exchange{
			withReqCT(ex("alice", "POST", "https://api.example.test/pkg.Svc/"+method, 200),
				"application/grpc"),
		})
		if !verdicts(entries)[VerdictSensitive] {
			t.Fatalf("method %q must flag sensitive: %+v", method, entries)
		}
	}
}

func TestOrdinaryMethodNotSensitive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/GetUser", 200),
		ex("alice", "POST", "https://api.example.test/grpc.health.v1.Health/Check", 200),
	})
	seen := verdicts(entries)
	if seen[VerdictSensitive] || seen[VerdictReflection] || seen[VerdictPlaintext] {
		t.Fatalf("ordinary methods must be quiet inventory only: %+v", entries)
	}
	if len(entries) != 2 {
		t.Fatalf("want one inventory entry per method: %+v", entries)
	}
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("inventory must be quiet: %+v", e)
		}
	}
}

func TestPlaintextGRPC(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://api.example.test/shop.v1.UserService/GetUser", 200),
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/ListUsers", 200),
	})
	plain, ok := find(entries, VerdictPlaintext)
	if !ok || !plain.Loud {
		t.Fatalf("entries=%+v", entries)
	}
	if plain.RPCMethod != "GetUser" {
		t.Fatalf("only the http:// call is plaintext: %+v", plain)
	}
	if !strings.Contains(plain.Detail(), "plaintext") {
		t.Fatalf("detail wrong: %s", plain.Detail())
	}
}

func TestPlaintextUppercaseScheme(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "HTTP://api.example.test/shop.v1.UserService/GetUser", 200),
	})
	if !verdicts(entries)[VerdictPlaintext] {
		t.Fatalf("scheme match must be case-insensitive: %+v", entries)
	}
}

func TestErrorDetailPresenceOnly(t *testing.T) {
	// grpc-message is not value-allowlisted: presence is
	// recorded, the value never is. Even if a foreign
	// recording smuggled a value in, it must not surface.
	e := withRespHeaders(
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/GetUser", 200),
		models.HeaderRecord{Name: "grpc-message", Present: true, Value: "pq: password authentication failed for user admin"},
		models.HeaderRecord{Name: "grpc-status", Present: true},
	)
	entries := Analyze([]models.Exchange{e})
	errEntry, ok := find(entries, VerdictError)
	if !ok || errEntry.Loud {
		t.Fatalf("entries=%+v", entries)
	}
	for _, en := range entries {
		if strings.Contains(en.Detail(), "password") || strings.Contains(en.Template, "password") {
			t.Fatalf("grpc-message value leaked: %+v / %s", en, en.Detail())
		}
	}
	if !strings.Contains(errEntry.Detail(), "value never recorded") {
		t.Fatalf("detail wrong: %s", errEntry.Detail())
	}
}

func TestErrorDetailOnErrorStatus(t *testing.T) {
	// Unlike the served verdicts, error detail fires on
	// non-2xx too — and only that verdict.
	e := withRespHeaders(
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/DeleteUser", 500),
		models.HeaderRecord{Name: "grpc-message", Present: true},
	)
	entries := Analyze([]models.Exchange{e})
	if len(entries) != 1 || entries[0].Verdict != VerdictError {
		t.Fatalf("entries=%+v", entries)
	}
	if len(entries[0].Statuses) != 1 || entries[0].Statuses[0] != 500 {
		t.Fatalf("statuses wrong: %+v", entries[0])
	}
}

func TestGRPCStatusAloneNoErrorVerdict(t *testing.T) {
	e := withRespHeaders(
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/GetUser", 200),
		models.HeaderRecord{Name: "grpc-status", Present: true},
	)
	entries := Analyze([]models.Exchange{e})
	if verdicts(entries)[VerdictError] {
		t.Fatalf("grpc-status presence alone is normal: %+v", entries)
	}
}

func TestContentTypeDetectionVariants(t *testing.T) {
	for _, ct := range []string{
		"application/grpc",
		"application/grpc+proto",
		"application/grpc+json",
		"application/grpc-web",
		"application/grpc-web+proto",
		"Application/GRPC",
		"application/grpc; charset=utf-8",
		" application/grpc ",
	} {
		// Path deliberately not gRPC-shaped: detection
		// must come from the content type alone.
		entries := Analyze([]models.Exchange{
			withReqCT(ex("alice", "POST", "https://api.example.test/rpc", 200), ct),
		})
		if !verdicts(entries)[VerdictMethod] {
			t.Fatalf("content-type %q must detect gRPC: %+v", ct, entries)
		}
	}
}

func TestContentTypeResponseSide(t *testing.T) {
	e := withRespHeaders(
		ex("alice", "POST", "https://api.example.test/rpc", 200),
		models.HeaderRecord{Name: "content-type", Present: true, Value: "application/grpc"},
	)
	if !verdicts(Analyze([]models.Exchange{e}))[VerdictMethod] {
		t.Fatal("response content-type must detect gRPC")
	}
}

func TestContentTypeLookalikesRejected(t *testing.T) {
	for _, ct := range []string{
		"application/grpcfoo",
		"application/json",
		"text/plain",
		"application/x-grpc",
	} {
		entries := Analyze([]models.Exchange{
			withReqCT(ex("alice", "POST", "https://api.example.test/rpc", 200), ct),
		})
		if len(entries) != 0 {
			t.Fatalf("content-type %q must not detect gRPC: %+v", ct, entries)
		}
	}
}

func TestRESTDottedPathsNotFlagged(t *testing.T) {
	// Ordinary REST shapes the strict path rule must not
	// claim: versioned prefix, file download, lowercase
	// or all-caps final segment, extra segments, non-POST.
	cases := []models.Exchange{
		ex("alice", "POST", "https://api.example.test/api/v1.2/CreateThing", 200),
		ex("alice", "POST", "https://api.example.test/files/report.pdf/Download", 200),
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/getuser", 200),
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/GETUSER", 200),
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/Get-User", 200),
		ex("alice", "POST", "https://api.example.test/UserService/GetUser", 200),
		ex("alice", "GET", "https://api.example.test/shop.v1.UserService/GetUser", 200),
		ex("alice", "POST", "https://api.example.test/1shop.v1/GetUser", 200),
		ex("alice", "POST", "https://api.example.test/shop..UserService/GetUser", 200),
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/G", 200),
	}
	for _, e := range cases {
		if entries := Analyze([]models.Exchange{e}); len(entries) != 0 {
			t.Fatalf("%s %s must not flag: %+v", e.Method, e.URL, entries)
		}
	}
}

func TestPrefixedPathNeedsContentType(t *testing.T) {
	url := "https://api.example.test/api/shop.v1.UserService/DeleteUser"
	if entries := Analyze([]models.Exchange{ex("alice", "POST", url, 200)}); len(entries) != 0 {
		t.Fatalf("prefixed path without headers is missed by design: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST", url, 200), "application/grpc"),
	})
	sens, ok := find(entries, VerdictSensitive)
	if !ok {
		t.Fatalf("entries=%+v", entries)
	}
	// Prefix stays in the template; service/method are
	// the final two segments.
	if sens.Template != "/api/shop.v1.UserService/DeleteUser" ||
		sens.Service != "shop.v1.UserService" || sens.RPCMethod != "DeleteUser" {
		t.Fatalf("prefixed entry wrong: %+v", sens)
	}
}

func TestDedupeAndSortOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/b.v1.Svc/GetThing", 200),
		ex("alice", "POST", "https://api.example.test/a.v1.Svc/GetThing", 200),
		ex("alice", "POST", "https://api.example.test/a.v1.Svc/DeleteThing", 200),
		ex("alice", "POST", "http://api.example.test/a.v1.Svc/DeleteThing", 200),
		ex("alice", "POST", "https://api.example.test/a.v1.Svc/GetThing", 201),
	})
	// a/DeleteThing: sensitive + plaintext + method;
	// a/GetThing: method (2 hits, 200+201);
	// b/GetThing: method.
	if len(entries) != 5 {
		t.Fatalf("entries=%+v", entries)
	}
	// Loud first (template, then verdict), then quiet.
	wantOrder := []string{
		VerdictPlaintext, // /a.../DeleteThing, grpc_plaintext < grpc_sensitive...
		VerdictSensitive,
		VerdictMethod, // /a.../DeleteThing
		VerdictMethod, // /a.../GetThing
		VerdictMethod, // /b.../GetThing
	}
	for i, want := range wantOrder {
		if entries[i].Verdict != want {
			t.Fatalf("entry %d verdict=%q want %q: %+v", i, entries[i].Verdict, want, entries)
		}
	}
	get, _ := find(entries[3:], VerdictMethod)
	if get.Hits != 2 || len(get.Statuses) != 2 || get.Statuses[0] != 200 || get.Statuses[1] != 201 {
		t.Fatalf("dedupe/statuses wrong: %+v", get)
	}
}

func TestTokenShapedSegmentFolded(t *testing.T) {
	// A token-shaped method segment containing a sensitive
	// keyword: the verdict fires on the raw name, but the
	// token itself must not survive into template/fields.
	token := "DeleteUserX9kQ2mZ8pL4vN7rT1w"
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST", "https://api.example.test/pkg.Svc/"+token, 200),
			"application/grpc"),
	})
	sens, ok := find(entries, VerdictSensitive)
	if !ok {
		t.Fatalf("entries=%+v", entries)
	}
	if sens.RPCMethod != "{redacted}" || strings.Contains(sens.Template, token) {
		t.Fatalf("token segment not folded: %+v", sens)
	}
	if strings.Contains(sens.Detail(), token) {
		t.Fatalf("token leaked into detail: %s", sens.Detail())
	}
}

func TestBarePathContentTypeOnly(t *testing.T) {
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST", "https://api.example.test/", 200), "application/grpc"),
		withReqCT(ex("alice", "POST", "https://api.example.test/onlyone", 200), "application/grpc"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries=%+v", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictMethod {
			t.Fatalf("bare paths are inventory only: %+v", e)
		}
	}
	// Sorted by template: "/" before "/onlyone".
	if entries[0].Template != "/" || entries[0].Service != "" || entries[0].RPCMethod != "" {
		t.Fatalf("root entry wrong: %+v", entries[0])
	}
	if entries[1].Service != "" || entries[1].RPCMethod != "onlyone" {
		t.Fatalf("single-segment entry wrong: %+v", entries[1])
	}
}

func TestNonGRPCAndMalformedIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/orders", 200),
		ex("alice", "POST", "https://api.example.test/%zz", 200),
		ex("alice", "POST", "", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("entries=%+v", entries)
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil input: %+v", got)
	}
}

func TestInputsNotMutated(t *testing.T) {
	e := withRespHeaders(
		ex("alice", "POST", "https://api.example.test/shop.v1.UserService/GetUser", 200),
		models.HeaderRecord{Name: "grpc-message", Present: true},
	)
	before := e
	_ = Analyze([]models.Exchange{e})
	if e.Method != before.Method || e.URL != before.URL || e.Status != before.Status ||
		len(e.ResponseHeaders) != len(before.ResponseHeaders) ||
		e.ResponseHeaders[0].Name != before.ResponseHeaders[0].Name ||
		e.ResponseHeaders[0].Present != before.ResponseHeaders[0].Present {
		t.Fatalf("input mutated: %+v", e)
	}
}

func TestDetailUnknownVerdict(t *testing.T) {
	e := Entry{Verdict: "something_else", Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e.Detail(), "1 hit(s)") {
		t.Fatalf("detail wrong: %s", e.Detail())
	}
}
