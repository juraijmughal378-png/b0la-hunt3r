package csrfguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-19: lookalike spellings must not split
// aggregation or hide a defence, secret-shaped labels must
// never print, camelCase/glued dangerous actions must not
// hide under a low-risk token, and proxy-added tracing
// headers are not a CSRF defence.

func TestH19IdentityLabelLeakageAndSplitting(t *testing.T) {
	entries := Analyze([]models.Exchange{
		cookiePost("sk-live-FAKESECRETVALUE123", "https://api.example.test/v1/transfer", 200),
		cookiePost("alice@example.test", "https://api.example.test/v1/transfer", 200),
		cookiePost(strings.Repeat("a", 500), "https://api.example.test/v1/transfer", 200),
		cookiePost("alice\u202e", "https://api.example.test/v1/transfer", 200),
		cookiePost("ａlice", "https://api.example.test/v1/transfer", 200),
		cookiePost("alice", "https://api.example.test/v1/transfer", 200),
	})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	joined := strings.Join(e.Identities, " ") + e.Detail()
	for _, leak := range []string{"sk-live-FAKESECRETVALUE123", "alice@example.test",
		strings.Repeat("a", 200), "\u202e", "ａlice"} {
		if strings.Contains(joined, leak) {
			t.Fatalf("identity leak %q in %q", leak, joined)
		}
	}
	// alice spellings aggregate to one identity.
	count := 0
	for _, id := range e.Identities {
		if id == "alice" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("alice identities = %q", e.Identities)
	}
	// Two distinct secret-shaped labels stay distinct records.
	entries = Analyze([]models.Exchange{
		cookiePost("sk-live-AAAAAAAAAAAAAAAA", "https://api.example.test/v1/transfer", 200),
		cookiePost("sk-live-BBBBBBBBBBBBBBBB", "https://api.example.test/v1/transfer", 200),
	})
	e = hardeningOnly(t, entries, VerdictNoDefence)
	if len(e.Identities) != 2 {
		t.Fatalf("secret labels merged: %q", e.Identities)
	}
}

func TestH19MethodAndHeaderLookalikes(t *testing.T) {
	// Fullwidth / zero-width method spellings are still POST.
	for _, method := range []string{"ＰＯＳＴ", "PO\u200bST", "POST\u202e"} {
		ex := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
		ex.Method = method
		entries := Analyze([]models.Exchange{ex})
		e := hardeningOnly(t, entries, VerdictNoDefence)
		if e.Method != "POST" {
			t.Fatalf("method %q rendered %q", method, e.Method)
		}
	}
	// Fullwidth cookie header still evidences ambient auth.
	ex := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
	ex.RequestHeaders = []models.HeaderRecord{hdr("ｃookie")}
	hardeningOnly(t, Analyze([]models.Exchange{ex}), VerdictNoDefence)
	// Fullwidth / zero-width token header is still a defence.
	for _, name := range []string{"ｘ-csrf-token", "x-csrf\u200b-token"} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		hardeningOnly(t, entries, VerdictDefence)
	}
	// Underscore spellings seen from PHP-era frameworks.
	for _, name := range []string{"x_csrf_token", "requestverificationtoken"} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, name)})
		got := hardeningOnly(t, entries, VerdictDefence)
		if !reflect.DeepEqual(got.Defences, []string{DefenceTokenHeader}) {
			t.Fatalf("header %q defences=%v", name, got.Defences)
		}
	}
}

func TestH19SameSiteSpellings(t *testing.T) {
	for _, tc := range []struct {
		sameSite string
		secure   bool
		verdict  string
	}{
		{"lax\u200b", true, VerdictDefence},
		{"ｌａｘ", true, VerdictDefence},
		{"none\u200b", false, VerdictWeakCookie},
		{"banana", true, VerdictWeakCookie},
	} {
		p := cookiePost("alice", "https://api.example.test/v1/transfer", 200)
		p.ResponseHeaders = []models.HeaderRecord{setCookie(session(tc.sameSite, tc.secure))}
		entries := Analyze([]models.Exchange{p})
		if len(byVerdict(entries, tc.verdict)) != 1 {
			t.Errorf("SameSite=%q secure=%v: want one %s, entries=%v",
				tc.sameSite, tc.secure, tc.verdict, hardeningVerdicts(entries))
		}
	}
}

func TestH19LowRiskCamelAndGluedDangerous(t *testing.T) {
	for _, path := range []string{
		"/telemetry/deleteAccount",
		"/analytics/transferMoney",
		"/ping/changePassword",
		"/metrics/adminPanel",
		"/beacon/deleteuser",
		"/telemetry/updateEmail",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200)})
		if len(byVerdict(entries, VerdictNoDefence)) != 1 {
			t.Errorf("dangerous path %s silenced: %v", path, hardeningVerdicts(entries))
		}
	}
	// Genuine low-risk surfaces stay quiet, camelCase included.
	for _, path := range []string{
		"/api/telemetry", "/api/telemetryEvents", "/account/logout",
		"/analytics/payday",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test"+path, 200)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("%s flagged loud: %+v", path, e)
			}
		}
	}
}

func TestH19InfraTracingHeadersNotDefence(t *testing.T) {
	for _, header := range []string{
		"x-amzn-trace-id", "x-envoy-decorator-operation",
		"x-b3-traceid", "x-datadog-trace-id", "x-cloud-trace-context",
		"x-request-id", "x-correlation-id",
		"x-client-ip", "x-cluster-client-ip", "x-original-host",
		"x-http-method-override", "x-method-override",
	} {
		entries := Analyze([]models.Exchange{
			cookiePost("alice", "https://api.example.test/v1/transfer", 200, header)})
		if len(byVerdict(entries, VerdictNoDefence)) != 1 {
			t.Errorf("header %q counted as defence: %v", header, hardeningVerdicts(entries))
		}
	}
	// A genuine application custom header still counts.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/transfer", 200, "x-tenant-id")})
	hardeningOnly(t, entries, VerdictDefence)
}

func TestH19TemplateLeakageAndSplitting(t *testing.T) {
	// Colon credential pair must not print its value.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/user:huntersecret/transfer", 200)})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if strings.Contains(e.Template+e.Detail(), "huntersecret") {
		t.Fatalf("colon credential leaked: %q", e.Template)
	}
	// Bidi in a segment is stripped; fullwidth aggregates.
	entries = Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/pro\u202ejects/transfer", 200),
		cookiePost("bob", "https://api.example.test/v1/projects/transfer", 200),
		cookiePost("carol", "https://api.example.test/v1/ｐrojects/transfer", 200),
	})
	e = hardeningOnly(t, entries, VerdictNoDefence)
	if e.Hits != 3 || strings.Contains(e.Template, "\u202e") {
		t.Fatalf("segment splitting/spoofing: %+v", e)
	}
	// A long plain slug segment is capped, not printed whole.
	long := strings.Repeat("abcdefghij", 60)
	entries = Analyze([]models.Exchange{
		cookiePost("alice", "https://api.example.test/v1/"+long+"/transfer", 200)})
	e = hardeningOnly(t, entries, VerdictNoDefence)
	if strings.Contains(e.Template, long) || len(e.Template) > 200 {
		t.Fatalf("long segment printed: len=%d", len(e.Template))
	}
	// Backslash URL spelling templates like the slash form,
	// and SameSite posture recorded on it governs.
	get := models.Exchange{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             `https://api.example.test\v1\transfer`,
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session("lax", true))},
	}
	entries = Analyze([]models.Exchange{get,
		cookiePost("alice", "https://api.example.test/v1/transfer", 200)})
	if len(byVerdict(entries, VerdictDefence)) != 1 ||
		len(byVerdict(entries, VerdictNoDefence)) != 0 {
		t.Fatalf("backslash URL split from template/posture: %v", hardeningVerdicts(entries))
	}
}

func TestH19HostCanonicalisation(t *testing.T) {
	// Loopback spellings are one origin for posture.
	get := models.Exchange{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL:             "https://[0:0:0:0:0:0:0:1]/v1/transfer",
		RequestHeaders:  []models.HeaderRecord{hdr("cookie")},
		ResponseHeaders: []models.HeaderRecord{setCookie(session("lax", true))},
	}
	for _, u := range []string{
		"https://[::1]/v1/transfer",
		"https://localhost/v1/transfer",
		"https://127.0.0.1/v1/transfer",
	} {
		entries := Analyze([]models.Exchange{get, cookiePost("alice", u, 200)})
		if len(byVerdict(entries, VerdictDefence)) != 1 ||
			len(byVerdict(entries, VerdictNoDefence)) != 0 {
			t.Errorf("loopback spelling %s split posture: %v", u, hardeningVerdicts(entries))
		}
	}
	// Unicode-dot and repeated-trailing-dot hosts aggregate.
	entries := Analyze([]models.Exchange{
		cookiePost("alice", "https://app。example。test/v1/transfer", 200),
		cookiePost("bob", "https://app.example.test../v1/transfer", 200),
		cookiePost("carol", "https://app.example.test/v1/transfer", 200),
	})
	e := hardeningOnly(t, entries, VerdictNoDefence)
	if e.Hits != 3 {
		t.Fatalf("host spelling split: %+v", entries)
	}
}

func TestH19SortDeterminismAcrossHosts(t *testing.T) {
	in := []models.Exchange{
		cookiePost("alice", "https://a.example.test/v1/transfer", 200),
		cookiePost("bob", "https://b.example.test/v1/transfer", 200),
		cookiePost("carol", "https://c.example.test/v1/transfer", 200),
	}
	first := Analyze(in)
	if len(first) != 3 {
		t.Fatalf("entries=%+v", first)
	}
	for i := 0; i < 50; i++ {
		if got := Analyze(in); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d order flipped: %+v vs %+v", i, got, first)
		}
	}
}

func TestH19DetailHandBuiltScrub(t *testing.T) {
	e := Entry{
		Template: "/v1/transfer", Method: "POST", Verdict: VerdictDefence,
		Identities: []string{"sk-live-FAKESECRETVALUE123", "alice\nFAKE loud"},
		Hits:       1, Statuses: []int{200},
		Defences: []string{"sk-live-FAKESECRETVALUE123", DefenceOrigin},
	}
	d := e.Detail()
	if strings.Contains(d, "sk-live-FAKESECRETVALUE123") || strings.Contains(d, "\n") {
		t.Fatalf("hand-built Detail leaked: %q", d)
	}
	if !strings.Contains(d, DefenceOrigin) {
		t.Fatalf("known defence dropped: %q", d)
	}
}
