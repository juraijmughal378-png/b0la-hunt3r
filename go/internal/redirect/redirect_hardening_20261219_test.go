package redirect

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-19 hardening: host control/format injection via
// percent-encoded spellings, identity-label leakage,
// parameter aggregation/bracket carriers, semicolon
// carriers, BOM bodies, template/Detail scrubbing and
// punycode same-host comparison.

func h19Next(value string, status int) models.Exchange {
	return ex("alice", "GET",
		"https://app.example.test/login?next="+url.QueryEscape(value),
		status, "")
}

func h19NoControls(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0xad ||
			r >= 0x200b && r <= 0x200f || r >= 0x202a && r <= 0x202e ||
			r >= 0x2060 && r <= 0x2064 || r == 0xfeff {
			t.Fatalf("%s carries control/format %U: %q", what, r, s)
		}
	}
}

func TestH19HostControlInjection(t *testing.T) {
	for _, value := range []string{
		"//evil%0aFAKE.example/",
		"//evil%09.example/",
		"//evil%20.example/",
		"//evil%E2%80%AE.example/",
		"https://evil%0dFAKE.example/",
		"//evil%5cFAKE.example/",
	} {
		e := only(t, Analyze([]models.Exchange{h19Next(value, 302)}))
		if e.Verdict != VerdictExternalObserved {
			t.Errorf("next=%q verdict = %s, want external observed", value, e.Verdict)
		}
		for _, host := range e.ExternalHosts {
			h19NoControls(t, "host", host)
			if strings.ContainsAny(host, " \t\\") {
				t.Errorf("next=%q host %q carries space/backslash", value, host)
			}
		}
		h19NoControls(t, "detail", e.Detail())
		if strings.Contains(e.Detail(), "FAKE") &&
			!strings.Contains(strings.Join(e.ExternalHosts, ","), "fake") {
			t.Errorf("next=%q detail injection: %q", value, e.Detail())
		}
	}
}

func TestH19IdentityLabelLeakageAndFolding(t *testing.T) {
	secret := "sk-live-9f8e7d6c5b4a3210fedcba"
	entries := Analyze([]models.Exchange{
		ex(secret, "GET", "https://app.example.test/login?next=//evil.example/", 302, ""),
		ex("alice@example.test", "GET", "https://app.example.test/login?next=//evil.example/", 302, ""),
		ex("alice\u202e", "GET", "https://app.example.test/login?next=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?next=//evil.example/", 302, ""),
		ex(strings.Repeat("b", 500), "GET", "https://app.example.test/login?next=//evil.example/", 302, ""),
	})
	e := only(t, entries)
	joined := strings.Join(e.Identities, ",")
	if strings.Contains(joined, secret) || strings.Contains(e.Detail(), secret) {
		t.Fatalf("secret identity leaked: %v", e.Identities)
	}
	if strings.Contains(joined, "alice@example.test") {
		t.Fatalf("email identity leaked: %v", e.Identities)
	}
	alice := 0
	for _, id := range e.Identities {
		h19NoControls(t, "identity", id)
		if len([]rune(id)) > 128 {
			t.Fatalf("identity unbounded: %d runes", len([]rune(id)))
		}
		if id == "alice" {
			alice++
		}
	}
	if alice != 1 {
		t.Fatalf("alice spellings split: %v", e.Identities)
	}
}

func TestH19ParamAggregationAndBrackets(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://app.example.test/login?Next=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?next=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?NEXT=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?next[]=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?next[0]=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?return_to=//evil.example/", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?returnTo=//evil.example/", 302, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want next + returnto aggregated", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictExternalObserved {
			t.Fatalf("entry = %+v", e)
		}
	}
	// next family: 3 case spellings + 2 bracket carriers.
	found := false
	for _, e := range entries {
		if e.Hits == 5 {
			found = true
		}
	}
	if !found {
		t.Fatalf("next hits not aggregated: %+v", entries)
	}
}

func TestH19ParamLookalikeNames(t *testing.T) {
	for _, name := range []string{
		"ｎｅｘｔ", "ne\u202ext", "ne\u200bxt",
		"destination_url", "target_url", "continue_url",
		"back_url", "forward_url", "goto_url",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET",
				"https://app.example.test/login?"+url.QueryEscape(name)+"=//evil.example/",
				302, ""),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
			t.Errorf("param %q: %+v, want external observed", name, entries)
			continue
		}
		h19NoControls(t, "param", entries[0].Param)
	}
	// Lookalikes that are not redirect parameters stay quiet.
	for _, name := range []string{"nextpage", "urlish", "targeting", "callback_id"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET",
				"https://app.example.test/login?"+name+"=//evil.example/",
				302, ""),
		})
		if len(entries) != 0 {
			t.Errorf("param %q: %+v, want quiet", name, entries)
		}
	}
}

func TestH19SemicolonCarriers(t *testing.T) {
	cases := []models.Exchange{
		ex("alice", "GET", "https://app.example.test/login?next=https://evil.example/;x=1", 302, ""),
		ex("alice", "GET", "https://app.example.test/login?x=1;next=https://evil.example/", 302, ""),
		ex("alice", "POST", "https://app.example.test/login", 302,
			"next=https://evil.example/&note=a;b"),
		ex("alice", "POST", "https://app.example.test/login", 302,
			"next=https://evil.example/;x=1"),
	}
	for _, exchange := range cases {
		entries := Analyze([]models.Exchange{exchange})
		if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
			t.Errorf("%s body=%q: %+v, want external observed",
				exchange.URL, exchange.RequestBody, entries)
		}
	}
}

func TestH19BOMBody(t *testing.T) {
	// The depth-6 walk bound is pinned design
	// (redirect_coverage2_test.go); a BOM prefix is not.
	for _, body := range []string{
		"\ufeff{\"next\":\"https://evil.example/\"}",
		"\ufeffnext=https://evil.example/",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://app.example.test/login", 302, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictExternalObserved {
			t.Errorf("body %.40q: %+v, want external observed", body, entries)
		}
	}
}

func TestH19MixedSlashAuthority(t *testing.T) {
	for _, value := range []string{
		`//\evil.example/`, `//\/evil.example/`, `///\evil.example/`,
	} {
		e := only(t, Analyze([]models.Exchange{h19Next(value, 302)}))
		if e.Verdict != VerdictExternalObserved ||
			!reflect.DeepEqual(e.ExternalHosts, []string{"evil.example"}) {
			t.Errorf("next=%q: %+v, want external evil.example", value, e)
		}
	}
}

func TestH19TemplateAndDetailScrub(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://app.example.test/login/admin\u202e/"+strings.Repeat("s", 500)+
				"?next=//evil.example/", 302, ""),
	}))
	h19NoControls(t, "template", e.Template)
	if len(e.Template) > 200 {
		t.Fatalf("template unbounded: %d bytes", len(e.Template))
	}
	// Hand-built hostile entry cannot inject through Detail.
	hostile := Entry{
		Template: "/login\nFAKE", Param: "next\rFAKE",
		Location: "query", Verdict: VerdictExternalObserved,
		ExternalHosts: []string{"evil.example\nFAKE", "ok.example"},
	}
	h19NoControls(t, "hand-built detail", hostile.Detail())
}

func TestH19PunycodeSameHost(t *testing.T) {
	// bücher.example == xn--bcher-kva.example.
	same := []struct{ page, value string }{
		{"https://xn--bcher-kva.example/login", "//bücher.example/home"},
		{"https://bücher.example/login", "//xn--bcher-kva.example/home"},
	}
	for _, tc := range same {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", tc.page+"?next="+url.QueryEscape(tc.value), 302, ""),
		}))
		if e.Verdict != VerdictRelativeOnly {
			t.Errorf("%s next=%q: %+v, want relative only", tc.page, tc.value, e)
		}
	}
	// External spellings aggregate to one host.
	entries := Analyze([]models.Exchange{
		h19Next("//bücher.example/", 302),
		h19Next("//xn--bcher-kva.example/", 302),
	})
	e := only(t, entries)
	if len(e.ExternalHosts) != 1 {
		t.Fatalf("external hosts split by spelling: %v", e.ExternalHosts)
	}
}
