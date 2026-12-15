package cachepoison

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 2026-12-15. Tests encode the documented
// contract; failures are bugs reported to the parent, not
// fixed here.

func hardeningEx(identity, method, rawURL string, status int,
	req, resp []models.HeaderRecord, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity, Method: method, URL: rawURL, Status: status,
		RequestHeaders: req, ResponseHeaders: resp, ResponseBody: body,
	}
}

var (
	hardeningUnkeyed = []models.HeaderRecord{hdr("x-forwarded-host", "")}
	hardeningPublic  = []models.HeaderRecord{hdr("cache-control", "public, max-age=60")}
)

func TestHardeningStatusAndMethodBoundaries(t *testing.T) {
	for _, status := range []int{-1, 0, 100, 199, 300, 301, 400, 404, 500} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test/home", status,
				hardeningUnkeyed, hardeningPublic, ""),
		})
		if len(entries) != 0 {
			t.Errorf("status %d: entries=%v, want none", status, verdicts(entries))
		}
	}
	for _, status := range []int{200, 201, 204, 299} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test/home", status,
				hardeningUnkeyed, hardeningPublic, ""),
		})
		only(t, entries, VerdictUnkeyedCacheable)
	}
	// Method case/whitespace normalised; only GET/HEAD count.
	for _, method := range []string{"get", "Get", " GET ", "head", "HEAD"} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", method, "https://a.example.test/home", 200,
				hardeningUnkeyed, hardeningPublic, ""),
		})
		e := only(t, entries, VerdictUnkeyedCacheable)
		if e.Method != strings.ToUpper(strings.TrimSpace(method)) {
			t.Errorf("method %q recorded as %q", method, e.Method)
		}
	}
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE", "OPTIONS", ""} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", method, "https://a.example.test/home", 200,
				hardeningUnkeyed, hardeningPublic, ""),
		})
		if len(entries) != 0 {
			t.Errorf("method %q: entries=%v, want none", method, verdicts(entries))
		}
	}
}

func TestHardeningCacheControlDirectiveEdges(t *testing.T) {
	cacheable := []string{
		"s-maxage=60, private", // s-maxage governs shared caches
		"max-age = 60",         // spaces around =
		"max-age=60, must-revalidate",
		"public, max-age=0", // public alone is shared-cacheable
		"s-maxage=1",
	}
	for _, cc := range cacheable {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test/home", 200,
				hardeningUnkeyed, []models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		if e := only(t, entries, VerdictUnkeyedCacheable); !e.Loud {
			t.Errorf("cc %q: want loud cacheable", cc)
		}
	}
	notCacheable := []string{
		"max-age=-60", "s-maxage=-1", "max-age=60.5",
		"must-revalidate", "proxy-revalidate, max-age=0",
		"no-cache", "private", "max-age=",
	}
	for _, cc := range notCacheable {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test/home", 200,
				hardeningUnkeyed, []models.HeaderRecord{hdr("cache-control", cc)}, ""),
		})
		for _, e := range entries {
			if e.Verdict == VerdictUnkeyedCacheable {
				t.Errorf("cc %q: must not be shared-cacheable", cc)
			}
		}
		only(t, entries, VerdictUnkeyedPresent)
	}
}

// Repeated list headers are legal HTTP and recorders may
// capture each occurrence: every Cache-Control / Vary
// record must be consulted, not just the first.
func TestHardeningRepeatedCacheControlAndVaryHeaders(t *testing.T) {
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{
				hdr("cache-control", "must-revalidate"),
				hdr("cache-control", "public, max-age=60"),
			}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)

	entries = Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("vary", "Accept-Encoding"),
				hdr("vary", "X-Forwarded-Host"),
			}, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnkeyedPresent {
		t.Fatalf("second Vary record ignored: %v", verdicts(entries))
	}
}

// s-maxage=0 expires shared copies at once and overrides
// the rest for shared caches, public included.
func TestHardeningSMaxAgeZeroOverridesPublic(t *testing.T) {
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{hdr("cache-control", "public, s-maxage=0, max-age=300")}, ""),
	})
	for _, e := range entries {
		if e.Verdict == VerdictUnkeyedCacheable {
			t.Fatalf("public+s-maxage=0 must not be shared-cacheable: %+v", entries)
		}
	}
}

func TestHardeningHeaderPresenceFlags(t *testing.T) {
	// Present=false records are not evidence either way.
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			[]models.HeaderRecord{{Name: "x-forwarded-host", Present: false}},
			hardeningPublic, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("absent unkeyed header flagged: %v", verdicts(entries))
	}
	entries = Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{{Name: "age", Present: false}}, ""),
	})
	only(t, entries, VerdictUnkeyedPresent)
	// Duplicate unkeyed records dedupe to one name.
	entries = Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			[]models.HeaderRecord{
				hdr("X-Forwarded-Host", ""), hdr("x-forwarded-host", ""),
			}, hardeningPublic, ""),
	})
	e := only(t, entries, VerdictUnkeyedCacheable)
	if len(e.Headers) != 1 {
		t.Fatalf("duplicate header names: %v", e.Headers)
	}
}

func TestHardeningVaryEdges(t *testing.T) {
	for _, vary := range []string{
		"X-FORWARDED-HOST", " x-forwarded-host , accept-encoding",
		"*", "accept-encoding,*",
	} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test/home", 200,
				hardeningUnkeyed,
				[]models.HeaderRecord{hdr("cache-control", "public"), hdr("vary", vary)}, ""),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictUnkeyedPresent {
			t.Errorf("vary %q: entries=%v, want quiet only", vary, verdicts(entries))
		}
	}
	// A lookalike name does not cover.
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/home", 200,
			hardeningUnkeyed,
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("vary", "x-forwarded-host-2, x-forwarded"),
			}, ""),
	})
	only(t, entries, VerdictUnkeyedCacheable)
}

func TestHardeningForeignHostShapes(t *testing.T) {
	pub := hardeningPublic
	// Uppercase scheme, userinfo+password, port, trailing
	// dot and duplicate spellings of one foreign host.
	body := `HTTPS://user:pass@EVIL.example.net.:8443/x ` +
		`https://evil.example.net/y http://evil.example.net/z`
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://shop.example.test/home", 200, nil, pub, body),
	})
	e := only(t, entries, VerdictForeignHost)
	if e.ForeignHosts != 1 {
		t.Fatalf("foreign hosts=%d, want 1 distinct", e.ForeignHosts)
	}
	// Subdomain of the request host is a different host.
	entries = Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://shop.example.test/home", 200, nil, pub,
			`https://cdn.shop.example.test/i.png`),
	})
	only(t, entries, VerdictForeignHost)
	// Relative and fragment links are not foreign hosts.
	entries = Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://shop.example.test/home", 200, nil, pub,
			`<a href="/x">x</a><a href="#top">t</a><a href="mailto:a@b.example">m</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("relative links flagged: %v", verdicts(entries))
	}
}

// The request host written with a trailing dot is the
// same host as the bare spelling in body links.
func TestHardeningOwnHostTrailingDotNotForeign(t *testing.T) {
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://shop.example.test./home", 200, nil,
			hardeningPublic, `<a href="https://shop.example.test/self">s</a>`),
	})
	if len(entries) != 0 {
		t.Fatalf("own host with trailing dot flagged foreign: %+v", entries)
	}
}

// A reflected unkeyed host commonly lands as a
// protocol-relative URL; that is the same poisoning shape
// as an absolute URL.
func TestHardeningProtocolRelativeForeignHost(t *testing.T) {
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://shop.example.test/home", 200, nil,
			hardeningPublic, `<script src="//evil.example.net/x.js"></script>`),
	})
	e := only(t, entries, VerdictForeignHost)
	if e.ForeignHosts != 1 {
		t.Fatalf("foreign hosts=%d, want 1", e.ForeignHosts)
	}
}

func TestHardeningTemplateAndPrivateShapes(t *testing.T) {
	// Opaque/separator/negative IDs collapse and aggregate;
	// token segments fold to {redacted}.
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET", "https://a.example.test/wallets/wallet-abcdef-123", 200,
			hardeningUnkeyed, hardeningPublic, ""),
		hardeningEx("bob", "GET", "https://a.example.test/wallets/a1b2c3d4e5", 200,
			hardeningUnkeyed, hardeningPublic, ""),
		hardeningEx("alice", "GET", "https://a.example.test/wallets/-123456", 200,
			hardeningUnkeyed, hardeningPublic, ""),
	})
	e := only(t, entries, VerdictUnkeyedCacheable)
	if e.Template != "/wallets/{id}" || e.Hits != 3 {
		t.Fatalf("template/hits = %q/%d", e.Template, e.Hits)
	}
	// Private tokens: whole-token only, case-insensitive,
	// percent-decoded segment.
	for _, path := range []string{"/ACCOUNT", "/user/my-profile", "/%61ccount", "/settings.json"} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test"+path, 200,
				nil, hardeningPublic, ""),
		})
		only(t, entries, VerdictCacheablePrivate)
	}
	for _, path := range []string{"/themes", "/me2", "/admins", "/profilex", "/accountant"} {
		entries := Analyze([]models.Exchange{
			hardeningEx("alice", "GET", "https://a.example.test"+path, 200,
				nil, hardeningPublic, ""),
		})
		if len(entries) != 0 {
			t.Errorf("%s flagged private: %v", path, verdicts(entries))
		}
	}
}

func TestHardeningValuesNeverRecorded(t *testing.T) {
	canary := "canary" + "secretvalue123"
	entries := Analyze([]models.Exchange{
		hardeningEx("alice", "GET",
			"https://user:"+canary+"@shop.example.test/home?token="+canary, 200,
			[]models.HeaderRecord{hdr("x-forwarded-host", canary)},
			[]models.HeaderRecord{
				hdr("cache-control", "public"),
				hdr("location", "https://"+canary+".example.net/"+canary),
			},
			`https://`+canary+`.example.net/`+canary),
	})
	if len(entries) == 0 {
		t.Fatal("expected entries")
	}
	for _, e := range entries {
		blob := fmt.Sprintf("%+v %#v %s", e, e, e.Detail())
		if strings.Contains(blob, canary) || strings.Contains(blob, "shop.example") {
			t.Fatalf("entry leaks value/host: %s", blob)
		}
	}
}

func TestHardeningDeterministicImmutableAggregation(t *testing.T) {
	input := []models.Exchange{
		hardeningEx("bob", "GET", "https://a.example.test/items/42", 201,
			[]models.HeaderRecord{hdr("x-host", ""), hdr("forwarded", "")},
			hardeningPublic, `https://one.example.net/x`),
		hardeningEx("alice", "GET", "https://a.example.test/items/7", 200,
			hardeningUnkeyed, hardeningPublic, `https://two.example.net/y https://one.example.net/z`),
		hardeningEx("alice", "HEAD", "https://a.example.test/account", 200,
			nil, hardeningPublic, ""),
	}
	snapshot := fmt.Sprintf("%+v", input)
	first := Analyze(input)
	for i := 0; i < 50; i++ {
		if got := Analyze(input); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n%+v\n%+v", i, got, first)
		}
	}
	reversed := []models.Exchange{input[2], input[1], input[0]}
	if got := Analyze(reversed); !reflect.DeepEqual(got, first) {
		t.Fatalf("reversed input differs:\n%+v\n%+v", got, first)
	}
	if fmt.Sprintf("%+v", input) != snapshot {
		t.Fatal("input mutated")
	}
	// Foreign hosts aggregate distinctly across hits.
	e := only(t, first, VerdictForeignHost)
	if e.ForeignHosts != 2 || e.Hits != 2 {
		t.Fatalf("foreign entry = %+v", e)
	}
	// Mutating a returned entry does not poison re-runs.
	first[0].Headers = append(first[0].Headers, "mutated")
	first[0].Identities[0] = "mutated"
	again := Analyze(input)
	for _, en := range again {
		for _, h := range en.Headers {
			if h == "mutated" {
				t.Fatal("returned slice aliases internal state")
			}
		}
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil input = %v, want non-nil empty", got)
	}
}

func TestHardeningVolumeCounts(t *testing.T) {
	input := make([]models.Exchange, 0, 2000)
	for i := 0; i < 2000; i++ {
		input = append(input, hardeningEx("alice", "GET",
			fmt.Sprintf("https://a.example.test/items/%d", i), 200,
			hardeningUnkeyed, hardeningPublic, ""))
	}
	entries := Analyze(input)
	e := only(t, entries, VerdictUnkeyedCacheable)
	if e.Hits != 2000 || e.Template != "/items/{id}" {
		t.Fatalf("entry = %+v", e)
	}
}
