package recovery

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, responseBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  responseBody,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestResetTokenInURLQuery(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/auth/reset-password?reset_token=s3cr3t-query-value-0123456789", 200, "{}"),
	}))
	if e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if strings.Join(e.TokenParams, ",") != "reset_token" {
		t.Fatalf("token params = %v", e.TokenParams)
	}
	if e.Endpoint != "lab/auth/reset-password" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if strings.Contains(e.Detail(), "s3cr3t-query-value") {
		t.Fatalf("detail leaks token value: %s", e.Detail())
	}
}

func TestResetTokenInURLPathLongToken(t *testing.T) {
	secret := "s3cr3tT0kenValue0123456789abcdef"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/auth/reset-password/"+secret, 200, "{}"),
	}))
	if e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Endpoint != "lab/auth/reset-password/{token}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if strings.Join(e.TokenParams, ",") != "path_token" {
		t.Fatalf("token params = %v", e.TokenParams)
	}
	if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
		t.Fatalf("token value leaked: %+v / %s", e, e.Detail())
	}
}

func TestResetTokenInURLNamedPathParam(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/reset/code/847201", 200, "{}"),
	}))
	if e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Endpoint != "lab/reset/code/{token}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if strings.Join(e.TokenParams, ",") != "code" {
		t.Fatalf("token params = %v", e.TokenParams)
	}
	if strings.Contains(e.Detail(), "847201") {
		t.Fatalf("detail leaks code value: %s", e.Detail())
	}
}

func TestResetTokenInResponse(t *testing.T) {
	secret := "s3cr3t-response-value-0123456789"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, `{"ok":true,"data":{"reset_token":"`+secret+`"}}`),
	}))
	if e.Verdict != VerdictResetTokenInResponse {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if strings.Join(e.ResponseTokenFields, ",") != "reset_token" {
		t.Fatalf("response fields = %v", e.ResponseTokenFields)
	}
	if strings.Contains(e.Detail(), secret) {
		t.Fatalf("detail leaks token value: %s", e.Detail())
	}
}

func TestResetTokenInResponseRefusedIgnored(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 403, `{"token":"s3cr3t-response-value-0123456789"}`),
	}))
	if e.Verdict != VerdictRefused || len(e.ResponseTokenFields) != 0 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestEnumerationSplit(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, "{}"),
		ex("bob", "POST", "http://lab/forgot", 404, "{}"),
	}))
	if e.Verdict != VerdictEnumerationSplit {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if strings.Join(e.Identities, ",") != "alice,bob" || strings.Join(e.ServedTo, ",") != "alice" {
		t.Fatalf("identities = %v served = %v", e.Identities, e.ServedTo)
	}
	if fmt.Sprint(e.Statuses) != "[200 404]" || e.Hits != 2 {
		t.Fatalf("statuses = %v hits = %d", e.Statuses, e.Hits)
	}
}

func TestEnumerationSplitSameIdentityNotSplit(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/forgot", 200, "{}"),
		ex("alice", "POST", "http://lab/forgot", 404, "{}"),
	}))
	if e.Verdict != VerdictServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestServedCrossIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("bob", "GET", "http://lab/forgot", 200, "{}"),
		ex("alice", "GET", "http://lab/forgot", 200, "{}"),
	}))
	if e.Verdict != VerdictServedCrossIdentity {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if strings.Join(e.ServedTo, ",") != "alice,bob" {
		t.Fatalf("served = %v", e.ServedTo)
	}
}

func TestServedSingleIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/account-recovery", 200, "{}"),
		ex("alice", "GET", "http://lab/account-recovery", 200, "{}"),
	}))
	if e.Verdict != VerdictServed || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestRefusedOnly4xx(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/reset-password", 403, "{}"),
		ex("bob", "POST", "http://lab/reset-password", 429, "{}"),
	}))
	if e.Verdict != VerdictRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if fmt.Sprint(e.Statuses) != "[403 429]" || len(e.ServedTo) != 0 {
		t.Fatalf("entry = %+v", e)
	}
	if !strings.Contains(e.Detail(), "only 4xx") {
		t.Fatalf("detail = %s", e.Detail())
	}
}

func TestGroupingTemplates(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/users/123/reset-password", 200, "{}"),
		ex("alice", "GET", "http://lab/users/456/reset-password", 200, "{}"),
		ex("alice", "GET", "http://lab/users/550e8400-e29b-41d4-a716-446655440000/reset-password", 200, "{}"),
		ex("alice", "GET", "http://lab/reset/aaaabbbbccccddddeeee0123456789", 200, "{}"),
		ex("alice", "GET", "http://lab/reset/ffffgggghhhhiiiijjjj9876543210", 200, "{}"),
		ex("alice", "POST", "http://lab/forgot", 200, "{}"),
		ex("alice", "GET", "http://other/forgot", 200, "{}"),
	})
	if len(entries) != 4 {
		t.Fatalf("want 4 grouped entries, got %d: %+v", len(entries), entries)
	}
	byEndpoint := map[string]Entry{}
	for _, e := range entries {
		byEndpoint[e.Method+" "+e.Endpoint] = e
	}
	if e := byEndpoint["GET lab/users/{id}/reset-password"]; e.Hits != 3 {
		t.Fatalf("id template entry = %+v", e)
	}
	if e := byEndpoint["GET lab/reset/{token}"]; e.Hits != 2 || e.Verdict != VerdictResetTokenInURL {
		t.Fatalf("token template entry = %+v", e)
	}
	if _, ok := byEndpoint["POST lab/forgot"]; !ok {
		t.Fatalf("method/host grouping missing POST lab/forgot: %+v", entries)
	}
	if _, ok := byEndpoint["GET other/forgot"]; !ok {
		t.Fatalf("method/host grouping missing GET other/forgot: %+v", entries)
	}
}

func TestRecoverySegmentCaseInsensitive(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/FORGOT", 200, "{}"),
		ex("alice", "GET", "http://lab/forgot", 200, "{}"),
		ex("alice", "GET", "http://lab/Password-Reset", 200, "{}"),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Endpoint == "lab/forgot" && e.Hits != 2 {
			t.Fatalf("case variants not grouped: %+v", e)
		}
	}
}

func TestSeveritySort(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/password-reset", 403, "{}"),
		ex("alice", "GET", "http://lab/account-recovery", 200, "{}"),
		ex("alice", "GET", "http://lab/unlock", 200, "{}"),
		ex("bob", "GET", "http://lab/unlock", 200, "{}"),
		ex("alice", "POST", "http://lab/recover", 200, "{}"),
		ex("bob", "POST", "http://lab/recover", 404, "{}"),
		ex("alice", "GET", "http://lab/reset?token=s3cr3t-query-value-0123456789", 200, "{}"),
		ex("alice", "POST", "http://lab/forgot", 200, `{"token":"s3cr3t-response-value-0123456789"}`),
	})
	want := []string{
		VerdictResetTokenInResponse,
		VerdictResetTokenInURL,
		VerdictEnumerationSplit,
		VerdictServedCrossIdentity,
		VerdictServed,
		VerdictRefused,
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d].Verdict = %s, want %s", i, entries[i].Verdict, verdict)
		}
		if entries[i].Detail() == "" {
			t.Fatalf("entries[%d] has empty Detail", i)
		}
	}
}

func TestTokenValuesAbsentFromEntriesAndDetail(t *testing.T) {
	secrets := []string{
		"s3cr3t-query-value-0123456789",
		"s3cr3tT0kenValue0123456789abcdef",
		"s3cr3t-response-value-0123456789",
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/reset?code="+secrets[0], 200, "{}"),
		ex("alice", "GET", "http://lab/reset-password/"+secrets[1], 200, "{}"),
		ex("alice", "POST", "http://lab/forgot", 200, `{"reset_token":"`+secrets[2]+`"}`),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		rendered := fmt.Sprintf("%+v %s", e, e.Detail())
		for _, secret := range secrets {
			if strings.Contains(rendered, secret) {
				t.Fatalf("secret leaked in %q", rendered)
			}
		}
	}
}

func TestNonRecoveryIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?token=s3cr3t-query-value-0123456789", 200, `{"token":"s3cr3t-response-value-0123456789"}`),
		ex("alice", "GET", "http://lab/users/123/profile", 200, "{}"),
		ex("alice", "POST", "http://lab/password/change", 200, "{}"),
		ex("alice", "GET", "http://lab/forgotten", 200, "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

// TestDetailCoversEveryVerdict: Detail must render for
// every verdict Analyze can assign, without leaking the
// token value that triggered it.
func TestDetailCoversEveryVerdict(t *testing.T) {
	scenarios := []struct {
		verdict   string
		exchanges []models.Exchange
	}{
		{VerdictResetTokenInResponse, []models.Exchange{
			ex("alice", "POST", "http://lab/auth/forgot-password", 200, `{"reset_token":"tok-value-123"}`)}},
		{VerdictResetTokenInURL, []models.Exchange{
			ex("alice", "GET", "http://lab/auth/reset-password?token=tok-value-123", 200, `{}`)}},
		{VerdictEnumerationSplit, []models.Exchange{
			ex("alice", "POST", "http://lab/auth/forgot-password", 200, `{}`),
			ex("bob", "POST", "http://lab/auth/forgot-password", 404, `{}`)}},
		{VerdictServedCrossIdentity, []models.Exchange{
			ex("alice", "GET", "http://lab/auth/reset-password", 200, `{}`),
			ex("bob", "GET", "http://lab/auth/reset-password", 200, `{}`)}},
		{VerdictServed, []models.Exchange{
			ex("alice", "GET", "http://lab/auth/reset-password", 200, `{}`)}},
		{VerdictRefused, []models.Exchange{
			ex("alice", "GET", "http://lab/auth/reset-password", 403, `{}`)}},
	}
	for _, sc := range scenarios {
		e := only(t, Analyze(sc.exchanges))
		if e.Verdict != sc.verdict {
			t.Fatalf("verdict = %s, want %s", e.Verdict, sc.verdict)
		}
		if d := e.Detail(); d == "" || strings.Contains(d, "tok-value-123") {
			t.Fatalf("detail for %s: %q", sc.verdict, d)
		}
	}
}

// TestPathTokenShapes: segments after a recovery segment
// are folded as path tokens when token-shaped (email,
// short digit code, mixed-case), while plain flow words
// stay literal.
func TestPathTokenShapes(t *testing.T) {
	cases := []struct {
		url      string
		endpoint string
		token    bool
	}{
		{"http://lab/auth/reset-password/alice@example.test",
			"lab/auth/reset-password/{token}", true},
		{"http://lab/auth/reset-password/abc123",
			"lab/auth/reset-password/{token}", true},
		{"http://lab/auth/reset-password/AbCdEfGhIjKl",
			"lab/auth/reset-password/{token}", true},
		{"http://lab/auth/reset-password/confirm",
			"lab/auth/reset-password/confirm", false},
		{"http://lab/auth/reset-password/password-reset-confirmation",
			"lab/auth/reset-password/password-reset-confirmation", false},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", c.url, 200, `{}`),
		}))
		if e.Endpoint != c.endpoint {
			t.Fatalf("%s: endpoint = %s, want %s", c.url, e.Endpoint, c.endpoint)
		}
		hasToken := len(e.TokenParams) > 0
		if hasToken != c.token {
			t.Fatalf("%s: token params = %v, want token=%v", c.url, e.TokenParams, c.token)
		}
	}
}
