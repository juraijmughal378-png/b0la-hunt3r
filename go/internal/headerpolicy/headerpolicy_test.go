package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hdr(name, value string) models.HeaderRecord {
	return models.HeaderRecord{Name: name, Present: true, Value: value}
}

// strongHardening keeps cache/CORS tests isolated from the
// wave-6 hardening verdicts: a captured response carries a
// full strong posture unless a test builds its exchange
// with rawExchange instead.
var strongHardening = []models.HeaderRecord{
	hdr("strict-transport-security", "max-age=31536000; includeSubDomains"),
	hdr("x-content-type-options", "nosniff"),
	hdr("x-frame-options", "DENY"),
	hdr("referrer-policy", "strict-origin-when-cross-origin"),
	hdr("permissions-policy", "camera=(), microphone=()"),
}

func exchange(method, url string, status int, req, resp []models.HeaderRecord) models.Exchange {
	if resp != nil {
		resp = append(append([]models.HeaderRecord{}, resp...), strongHardening...)
	}
	return rawExchange(method, url, status, req, resp)
}

func rawExchange(method, url string, status int, req, resp []models.HeaderRecord) models.Exchange {
	return models.Exchange{
		IdentityLabel: "alice", Method: method, URL: url, Status: status,
		RequestHeaders: req, ResponseHeaders: resp,
	}
}

var authReq = []models.HeaderRecord{hdr("authorization", "")}

func verdicts(entries []Entry) []string {
	out := []string{}
	for _, e := range entries {
		out = append(out, e.Verdict)
	}
	return out
}

func TestPrivatePublicCache(t *testing.T) {
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account/42", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=60")}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictPrivatePublicCache || got[0].Endpoint != "/account/{id}" {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(got[0].Detail(), "no-store") {
		t.Fatalf("detail = %q", got[0].Detail())
	}
}

func TestPrivateSharedCacheableSMaxAge(t *testing.T) {
	got := Analyze([]models.Exchange{
		exchange("GET", "https://api.example.test/account", 200,
			[]models.HeaderRecord{hdr("cookie", "")},
			[]models.HeaderRecord{hdr("cache-control", "max-age=0, s-maxage=300")}),
	})
	if len(got) != 1 || got[0].Verdict != VerdictPrivateSharedCache {
		t.Fatalf("got %+v", got)
	}
}

func TestCacheQuietShapes(t *testing.T) {
	cases := map[string]models.Exchange{
		"no-store": exchange("GET", "https://api.example.test/a", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "no-store")}),
		"private public": exchange("GET", "https://api.example.test/a", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "private, public")}),
		"public but unauthenticated": exchange("GET", "https://api.example.test/logo", 200, nil,
			[]models.HeaderRecord{hdr("cache-control", "public, max-age=86400")}),
		"max-age only authenticated": exchange("GET", "https://api.example.test/a", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "max-age=60")}),
		"s-maxage zero": exchange("GET", "https://api.example.test/a", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "s-maxage=0")}),
		"error status": exchange("GET", "https://api.example.test/a", 500, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public")}),
		"write method": exchange("POST", "https://api.example.test/a", 200, authReq,
			[]models.HeaderRecord{hdr("cache-control", "public")}),
	}
	for name, ex := range cases {
		if got := Analyze([]models.Exchange{ex}); len(got) != 0 {
			t.Errorf("%s: got %v, want quiet", name, verdicts(got))
		}
	}
}

func TestAbsentHeadersUnjudgeableNeverClaimed(t *testing.T) {
	// No capture at all: nothing claimed, counted
	// unjudgeable. Capture on with hardening absent: the
	// absence IS judged (wave 6) — but cache/CORS absence
	// still claims nothing.
	noCapture := []models.Exchange{
		rawExchange("GET", "https://api.example.test/a", 200, nil, nil),
	}
	if got := Analyze(noCapture); len(got) != 0 {
		t.Fatalf("uncaptured headers claimed: %+v", got)
	}
	cov := CoverageOf(noCapture)
	if cov.Scanned != 1 || cov.Unjudgeable != 1 || cov.HardeningJudged != 0 {
		t.Fatalf("coverage = %+v", cov)
	}
	captured := []models.Exchange{
		rawExchange("GET", "https://api.example.test/b", 200, authReq,
			[]models.HeaderRecord{hdr("content-type", "application/json")}),
	}
	got := verdicts(Analyze(captured))
	want := []string{VerdictHSTSMissing, VerdictFrameMissing, VerdictXCTOMissing,
		VerdictReferrerMissing, VerdictPermissionsMissing}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("captured-absent verdicts = %v, want %v", got, want)
	}
	cov = CoverageOf(captured)
	if cov.HardeningJudged != 1 || cov.Unjudgeable != 0 || cov.CacheJudged != 0 {
		t.Fatalf("coverage = %+v", cov)
	}
}

func TestCORSVerdicts(t *testing.T) {
	mk := func(origin, acao, acac string) models.Exchange {
		req := []models.HeaderRecord{}
		if origin != "" {
			req = append(req, hdr("origin", origin))
		}
		return exchange("GET", "https://api.example.test/data", 200, req,
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", acao),
				hdr("access-control-allow-credentials", acac),
			})
	}
	cases := []struct {
		name string
		ex   models.Exchange
		want string
	}{
		{"wildcard creds", mk("https://evil.example.test", "*", "true"), VerdictCORSWildcardCreds},
		{"null creds", mk("", "null", "true"), VerdictCORSNullOriginCreds},
		{"external reflected creds", mk("https://app.example.test", "https://app.example.test", "true"), VerdictCORSCredentialedExt},
		{"wildcard no creds quiet", mk("https://evil.example.test", "*", "false"), ""},
		{"same origin creds quiet", mk("https://api.example.test", "https://api.example.test", "true"), ""},
		{"external not reflected quiet", mk("https://other.example.test", "https://app.example.test", "true"), ""},
	}
	for _, tc := range cases {
		got := Analyze([]models.Exchange{tc.ex})
		if tc.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: got %v, want quiet", tc.name, verdicts(got))
			}
			continue
		}
		if len(got) != 1 || got[0].Verdict != tc.want {
			t.Errorf("%s: got %v, want %s", tc.name, verdicts(got), tc.want)
		}
	}
	// ACAC absent: unjudgeable, no claim.
	noACAC := exchange("GET", "https://api.example.test/data", 200, nil,
		[]models.HeaderRecord{hdr("access-control-allow-origin", "*")})
	if got := Analyze([]models.Exchange{noACAC}); len(got) != 0 {
		t.Fatalf("wildcard without ACAC claimed: %+v", got)
	}
}

func TestAggregationAndCoverage(t *testing.T) {
	ex := exchange("GET", "https://api.example.test/account/42", 200, authReq,
		[]models.HeaderRecord{hdr("cache-control", "public")})
	ex2 := ex
	ex2.IdentityLabel = "bob"
	ex2.URL = "https://api.example.test/account/43"
	got := Analyze([]models.Exchange{ex, ex2})
	if len(got) != 1 || got[0].Hits != 2 || strings.Join(got[0].Identities, ",") != "alice,bob" {
		t.Fatalf("got %+v", got)
	}
	cov := CoverageOf([]models.Exchange{ex, exchange("GET", "https://api.example.test/x", 200, nil, nil)})
	if cov.CacheJudged != 1 || cov.Unjudgeable != 1 || cov.HardeningJudged != 1 {
		t.Fatalf("coverage = %+v", cov)
	}
}
