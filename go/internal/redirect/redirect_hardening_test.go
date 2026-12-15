package redirect

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave, 2026-12-15. Browser URL parsing (WHATWG)
// strips ASCII tab/newline anywhere in a URL and leading
// C0 controls before parsing, so values that look relative
// or "other" to a strict parser still navigate externally
// when a server echoes them into a Location header or a
// page assigns them to location. None of these may be
// reported as the safe shape.
func TestHardeningBrowserStrippedCharacters(t *testing.T) {
	cases := map[string]string{
		"tab between slashes":     "http://lab/login?next=/%09/evil.example",
		"newline between slashes": "http://lab/login?next=/%0a/evil.example",
		"tab inside scheme":       "http://lab/login?next=ht%09tps://evil.example",
		"newline inside scheme":   "http://lab/login?next=https%0a://evil.example",
		"leading C0 control":      "http://lab/login?next=%01//evil.example",
	}
	for name, rawURL := range cases {
		t.Run(name, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", rawURL, 302, ""),
			}))
			if e.Verdict != VerdictExternalObserved {
				t.Fatalf("verdict = %s shapes = %v, want external observed", e.Verdict, e.Shapes)
			}
		})
	}
}

// A protocol-relative or backslash value pointing at the
// request's own host is the same benign shape as an
// absolute same-host URL; flagging it external is a false
// positive the absolute branch already avoids.
func TestHardeningProtocolRelativeOwnHostNotExternal(t *testing.T) {
	for name, rawURL := range map[string]string{
		"protocol relative": "http://lab/login?next=//lab/home",
		"backslash":         `http://lab/login?next=/\lab/home`,
	} {
		t.Run(name, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", rawURL, 302, ""),
			}))
			if e.Verdict != VerdictRelativeOnly || len(e.ExternalHosts) != 0 {
				t.Fatalf("own-host value flagged external: %+v", e)
			}
		})
	}
}

// Same-host comparison must survive the spellings browsers
// and servers treat as identical: trailing dot and the
// scheme's default port.
func TestHardeningSameHostSpellings(t *testing.T) {
	for name, rawURL := range map[string]string{
		"trailing dot":       "http://lab/login?next=http://lab./home",
		"default http port":  "http://lab/login?next=http://lab:80/home",
		"default https port": "http://lab/login?next=https://lab:443/home",
	} {
		t.Run(name, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", rawURL, 302, ""),
			}))
			if e.Shapes[ShapeAbsoluteSameHost] != 1 || e.Verdict != VerdictRelativeOnly {
				t.Fatalf("same-host spelling flagged external: %+v", e)
			}
		})
	}
}

// 304 Not Modified carries no Location and is not a
// redirect; counting it turns "external sent" into
// "external observed" on a response that redirected
// nowhere.
func TestHardening304IsNotARedirect(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=https://evil.example", 304, ""),
	}))
	if e.Verdict != VerdictExternalSent || e.Redirects != 0 || e.ExternalRedirs != 0 {
		t.Fatalf("304 counted as redirect: %+v", e)
	}
}

// A javascript:/data: value is not the safe shape: if the
// app reflects it into a client-side navigation or a
// meta refresh it executes/renders attacker content, so
// the verdict must not claim only relative/same-host
// values were observed.
func TestHardeningScriptSchemesNotSafeShape(t *testing.T) {
	for name, rawURL := range map[string]string{
		"javascript": "http://lab/login?next=javascript:alert(1)",
		"data":       "http://lab/login?next=data:text/html,hello",
	} {
		t.Run(name, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", rawURL, 302, ""),
			}))
			if e.Verdict == VerdictRelativeOnly {
				t.Fatalf("script scheme reported as safe shape: %+v detail=%s", e, e.Detail())
			}
		})
	}
}

// Login/logout forms post application/x-www-form-urlencoded
// bodies at least as often as JSON; a redirect parameter
// in a form body must be inventoried too.
func TestHardeningFormEncodedBodyInventoried(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/logout", 302,
			"next=https%3A%2F%2Fevil.example%2Fphish&confirm=yes"),
	})
	e := only(t, entries)
	if e.Location != LocationBody || e.Verdict != VerdictExternalObserved {
		t.Fatalf("form body entry = %+v", e)
	}
}

// A JSON redirect field holding an array of candidate
// targets still carries client-supplied redirect values.
func TestHardeningBodyArrayOfStringsInventoried(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/logout", 302,
			`{"next": ["https://evil.example/phish"]}`),
	})
	e := only(t, entries)
	if e.Location != LocationBody || e.Verdict != VerdictExternalObserved {
		t.Fatalf("array body entry = %+v", e)
	}
}

// Common redirect parameter spellings in real login and
// OAuth flows that the inventory currently misses.
func TestHardeningCommonParamVariants(t *testing.T) {
	for _, param := range []string{"nextUrl", "redirectTo", "callbackUrl", "returnPath"} {
		t.Run(param, func(t *testing.T) {
			entries := Analyze([]models.Exchange{
				ex("alice", "GET", "http://lab/login?"+param+"=https://evil.example", 302, ""),
			})
			e := only(t, entries)
			if e.Verdict != VerdictExternalObserved {
				t.Fatalf("%s entry = %+v", param, e)
			}
		})
	}
}

// External hosts are the evidence and must be named for
// the host spellings real values use: userinfo prefixes,
// underscore hostnames, IPv6 literals, and the //// form
// browsers collapse to //host.
func TestHardeningExternalHostsNamed(t *testing.T) {
	cases := map[string]struct{ rawURL, wantHost string }{
		"userinfo":   {"http://lab/login?next=//user@evil.example/phish", "evil.example"},
		"underscore": {"http://lab/login?next=//evil_host.example/phish", "evil_host.example"},
		"ipv6":       {"http://lab/login?next=//[2001:db8::1]/phish", "2001:db8::1"},
		"quad slash": {"http://lab/login?next=////evil.example/phish", "evil.example"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			e := only(t, Analyze([]models.Exchange{
				ex("alice", "GET", tc.rawURL, 302, ""),
			}))
			if len(e.ExternalHosts) != 1 || !strings.Contains(e.ExternalHosts[0], tc.wantHost) {
				t.Fatalf("hosts = %v, want %s named", e.ExternalHosts, tc.wantHost)
			}
		})
	}
}

// An exchange with no identity label must not invent an
// empty-string identity in the report.
func TestHardeningEmptyIdentityNotRecorded(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("", "GET", "http://lab/login?next=/home", 302, ""),
	}))
	for _, id := range e.Identities {
		if id == "" {
			t.Fatalf("empty identity recorded: %v", e.Identities)
		}
	}
}

// --- Behaviour that already holds; pinned so fixes for
// the cases above cannot regress it. ---

func TestHardeningAbsoluteUserinfoNamesRealHost(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=https://lab@evil.example/phish", 302, ""),
	}))
	if e.Verdict != VerdictExternalObserved ||
		len(e.ExternalHosts) != 1 || e.ExternalHosts[0] != "evil.example" {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Detail(), "lab@") {
		t.Fatalf("userinfo leaked into detail: %s", e.Detail())
	}
}

func TestHardeningUppercaseSchemeAndHostSameHost(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=HTTP://LAB/home", 302, ""),
	}))
	if e.Shapes[ShapeAbsoluteSameHost] != 1 || e.Verdict != VerdictRelativeOnly {
		t.Fatalf("entry = %+v", e)
	}
}

func TestHardeningPercentEncodedAndWhitespaceValues(t *testing.T) {
	encoded := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login?next=%2f%2fevil.example", 302, ""),
	}))
	if encoded.Shapes[ShapeProtocolRelative] != 1 {
		t.Fatalf("percent-encoded entry = %+v", encoded)
	}
	spaced := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/login", 302, `{"next": "  //evil.example  "}`),
	}))
	if spaced.Shapes[ShapeProtocolRelative] != 1 {
		t.Fatalf("whitespace entry = %+v", spaced)
	}
}

func TestHardeningAggregationDedupAndSort(t *testing.T) {
	exchanges := []models.Exchange{
		ex("bob", "GET", "http://lab/login?next=https://zzz.example", 302, ""),
		ex("alice", "GET", "http://lab/login?next=https://aaa.example", 200, ""),
		ex("bob", "GET", "http://lab/login?next=https://zzz.example", 302, ""),
		ex("alice", "GET", "http://lab/login?next=/home", 302, ""),
	}
	first := Analyze(exchanges)
	second := Analyze(exchanges)
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("nondeterministic output:\n%+v\n%+v", first, second)
	}
	e := only(t, first)
	if e.Hits != 4 || e.Redirects != 3 || e.ExternalRedirs != 2 {
		t.Fatalf("counts = %+v", e)
	}
	if strings.Join(e.Identities, ",") != "alice,bob" {
		t.Fatalf("identities = %v", e.Identities)
	}
	if strings.Join(e.ExternalHosts, ",") != "aaa.example,zzz.example" {
		t.Fatalf("hosts = %v", e.ExternalHosts)
	}
}

func TestHardeningDashedParamAndOpaqueTemplate(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/orders/-12345?return-url=/home", 302, ""),
	}))
	if e.Param != "return-url" {
		t.Fatalf("param = %q", e.Param)
	}
	if strings.Contains(e.Template, "12345") {
		t.Fatalf("id segment not folded: %q", e.Template)
	}
}

func TestHardeningInputsNotMutated(t *testing.T) {
	exchanges := []models.Exchange{
		ex("alice", "POST", "http://lab/login?next=https://evil.example", 302, `{"next": "/home"}`),
	}
	before := append([]models.Exchange{}, exchanges...)
	_ = Analyze(exchanges)
	if !reflect.DeepEqual(exchanges, before) {
		t.Fatalf("inputs mutated:\n%+v\n%+v", exchanges, before)
	}
}
