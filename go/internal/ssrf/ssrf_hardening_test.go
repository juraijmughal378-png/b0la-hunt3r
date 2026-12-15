package ssrf

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.

func hardeningBody(value string) string {
	return `{"url":` + quoteJSON(value) + `}`
}

func hardeningVerdict(t *testing.T, value string, status int) string {
	t.Helper()
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", status, hardeningBody(value)),
	})
	if len(entries) != 1 {
		return ""
	}
	return entries[0].Verdict
}

func TestHardeningIdentityNormalisation(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange(" alice ", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
	}))
	if !reflect.DeepEqual(entry.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", entry.Identities)
	}
}

func TestHardeningMethodSanitisation(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "GET\n# forged", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
	}))
	if strings.ContainsAny(entry.Method, "\n\r#") || strings.Contains(entry.Detail(), "\n") {
		t.Fatalf("method injection survived: method=%q detail=%q", entry.Method, entry.Detail())
	}
	entries := Analyze([]models.Exchange{
		exchange("alice", "  ", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("blank-method entry minted: %+v", entries)
	}
}

func TestHardeningEndpointHostSpellingGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com:443/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com./fetch?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		entries[0].Endpoint != "https://app.example.com/fetch" {
		t.Fatalf("host spellings split entries: %+v", entries)
	}
}

func TestHardeningEndpointTemplateFoldsShortIDsAndMatrixParams(t *testing.T) {
	for _, seg := range []string{
		"507f1f77bcf86cd799439011", // ObjectId
		"abc123", "cust_42", "-123", "42.json", "u12345",
	} {
		entry := onlyEntry(t, Analyze([]models.Exchange{
			exchange("alice", "GET",
				"https://app.example.com/items/"+seg+"/fetch?url=http://127.0.0.1/", 200, ""),
		}))
		if strings.Contains(entry.Endpoint, seg) {
			t.Errorf("segment %q leaked verbatim in endpoint %q", seg, entry.Endpoint)
		}
	}
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "GET",
			"https://app.example.com/fetch;jsessionid=zzz999secret?url=http://127.0.0.1/", 200, ""),
	}))
	if strings.Contains(entry.Endpoint, "zzz999secret") ||
		strings.Contains(entry.Endpoint, "jsessionid") {
		t.Fatalf("matrix parameter leaked in endpoint %q", entry.Endpoint)
	}
}

func TestHardeningEndpointPathSpellingGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/FETCH?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/./fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/x/../fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/%66etch?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 1 || entries[0].Hits != 5 {
		t.Fatalf("path spellings split entries: %+v", entries)
	}
}

func TestHardeningParamSpellingGrouping(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"image_url":"http://127.0.0.1/"}`),
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"imageUrl":"http://127.0.0.1/"}`),
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"image-url":"http://127.0.0.1/"}`),
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{" url ":"127.0.0.1"}`),
	})
	if len(entries) != 2 {
		t.Fatalf("param spellings split entries: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Param, "image") && e.Hits != 3 {
			t.Fatalf("image param hits = %d, want 3: %+v", e.Hits, entries)
		}
	}
}

func TestHardeningParamNameControlInjection(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			"{\"url\\n# forged\":\"http://127.0.0.1/\"}"),
	}))
	if strings.ContainsAny(entry.Param, "\n\r") || strings.Contains(entry.Detail(), "\n") {
		t.Fatalf("param-name injection survived: param=%q detail=%q", entry.Param, entry.Detail())
	}
}

func TestHardeningTrailingDotIPHosts(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1./admin":           VerdictInternalHostReferenced,
		"http://10.0.0.5./internal":         VerdictInternalHostReferenced,
		"http://169.254.169.254./latest/":   VerdictMetadataEndpointReferenced,
		"http://metadata.google.internal./": VerdictMetadataEndpointReferenced,
		"http://localhost./debug":           VerdictInternalHostReferenced,
	}
	for value, want := range cases {
		if got := hardeningVerdict(t, value, 200); got != want {
			t.Errorf("%s: verdict = %q, want %q", value, got, want)
		}
	}
}

func TestHardeningWHATWGValueSpellings(t *testing.T) {
	values := []string{
		"ht\ttps://127.0.0.1/admin",
		"http://127.0.0.1\n/admin",
		"\x01http://127.0.0.1/admin",
		"https:127.0.0.1/admin",
		`https:/\127.0.0.1/admin`,
		"////127.0.0.1/admin",
		"http://127。0。0。1/admin", // ideographic full stops, IDNA-mapped to dots
	}
	for _, value := range values {
		if got := hardeningVerdict(t, value, 200); got != VerdictInternalHostReferenced {
			t.Errorf("%q: verdict = %q, want %q", value, got, VerdictInternalHostReferenced)
		}
	}
}

func TestHardeningIPv6MetadataAndZone(t *testing.T) {
	// fd00:ec2::254 is the AWS IPv6 metadata endpoint.
	if got := hardeningVerdict(t, "http://[fd00:ec2::254]/latest/", 200); got != VerdictMetadataEndpointReferenced {
		t.Errorf("IPv6 metadata verdict = %q, want %q", got, VerdictMetadataEndpointReferenced)
	}
	if got := hardeningVerdict(t, "http://[fe80::1%25eth0]/admin", 200); got != VerdictInternalHostReferenced {
		t.Errorf("link-local zone verdict = %q, want %q", got, VerdictInternalHostReferenced)
	}
	if got := hardeningVerdict(t, "http://[::ffff:169.254.169.254]/latest/", 200); got != VerdictMetadataEndpointReferenced {
		t.Errorf("v4-mapped metadata verdict = %q, want %q", got, VerdictMetadataEndpointReferenced)
	}
}

func TestHardeningBroadcastAndExternalLooseIP(t *testing.T) {
	if got := hardeningVerdict(t, "http://255.255.255.255/admin", 200); got != VerdictInternalHostReferenced {
		t.Errorf("broadcast verdict = %q, want %q", got, VerdictInternalHostReferenced)
	}
	// An absolute URL is unambiguous even when its host is a
	// nonstandard encoding of a public address: inventoried
	// external, not dropped.
	for _, value := range []string{"http://0x08080808/", "http://010.0.0.1/", "http://134744072/"} {
		if got := hardeningVerdict(t, value, 200); got != VerdictURLParamServed {
			t.Errorf("%s: verdict = %q, want %q", value, got, VerdictURLParamServed)
		}
	}
}

func TestHardeningDestinationParamVariants(t *testing.T) {
	bodies := []string{
		`{"hostname":"redis"}`,
		`{"avatar":"//127.0.0.1/pic.png"}`,
		`{"image":"//10.0.0.9/pic.png"}`,
		`{"website":"//10.0.0.9/admin"}`,
	}
	for _, body := range bodies {
		entries := Analyze([]models.Exchange{
			exchange("alice", "POST", "https://app.example.com/proxy", 200, body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictInternalHostReferenced {
			t.Errorf("%s: entries = %+v, want one %q", body, entries, VerdictInternalHostReferenced)
		}
	}
}

func TestHardeningFormSemicolonSeparator(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/import", 200,
			"url=http%3A%2F%2F127.0.0.1%2Fadmin;name=x"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInternalHostReferenced {
		t.Fatalf("semicolon form entries = %+v, want one %q", entries, VerdictInternalHostReferenced)
	}
}

func TestHardeningUnknownVerdictDetail(t *testing.T) {
	e := Entry{Method: "GET", Endpoint: "https://app.example.com/fetch",
		Verdict: "bogus_verdict", Param: "url", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(e.Detail(), "external host category") {
		t.Fatalf("unknown verdict misreported as external/inconclusive: %s", e.Detail())
	}
}

func TestHardeningUnparseableEndpointsDoNotMerge(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "http://[::1", 200, hardeningBody("http://127.0.0.1/")),
		exchange("alice", "POST", "https://[::2", 200, hardeningBody("http://127.0.0.1/")),
	})
	if len(entries) == 1 && entries[0].Hits == 2 {
		t.Fatalf("distinct unparseable endpoints merged into one entry: %+v", entries)
	}
}

func TestHardeningMetadataSpellingsInvariant(t *testing.T) {
	values := []string{
		"http://0xA9FEA9FE/latest/",
		"http://0251.0376.0251.0376/latest/",
		"http://169.254.43518/latest/",
		"http://example.com@169.254.169.254/latest/",
		"http://169.254.169.254:80/latest/",
		"gopher://169.254.169.254/",
	}
	for _, value := range values {
		if got := hardeningVerdict(t, value, 403); got != VerdictMetadataEndpointReferenced {
			t.Errorf("%s: verdict = %q, want %q", value, got, VerdictMetadataEndpointReferenced)
		}
	}
	// Userinfo naming the metadata host but authority
	// external stays external.
	if got := hardeningVerdict(t, "http://169.254.169.254@example.com/", 200); got != VerdictURLParamServed {
		t.Errorf("userinfo decoy verdict = %q, want %q", got, VerdictURLParamServed)
	}
}

func TestHardeningSecretNeverLeaksInvariant(t *testing.T) {
	secret := "s3cr3t-value-do-not-print"
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"url":"http://user:`+secret+`@127.0.0.1/admin?token=`+secret+`"}`),
		exchange("alice", "GET",
			"https://app.example.com/fetch?url=https://example.net/"+secret, 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(entries), entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) ||
			strings.Contains(e.Param, secret) {
			t.Fatalf("secret leaked: %+v detail=%s", e, e.Detail())
		}
	}
}

func TestHardeningStatusBoundariesDeterminismImmutability(t *testing.T) {
	cases := map[int]string{
		199: VerdictURLParamInconclusive,
		200: VerdictURLParamServed,
		299: VerdictURLParamServed,
		300: VerdictURLParamInconclusive,
		304: VerdictURLParamInconclusive,
		400: VerdictURLParamRefused,
		499: VerdictURLParamRefused,
		500: VerdictURLParamInconclusive,
	}
	for status, want := range cases {
		if got := hardeningVerdict(t, "https://example.net/a", status); got != want {
			t.Errorf("status %d: verdict = %q, want %q", status, got, want)
		}
	}

	in := []models.Exchange{
		exchange("bob", "GET", "https://b.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://a.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://a.example.com/fetch?url=https://example.net/", 403, ""),
	}
	snapshot := make([]models.Exchange, len(in))
	copy(snapshot, in)
	first := Analyze(in)
	// Cross-host same path stays separate.
	if len(first) != 2 {
		t.Fatalf("cross-host entries merged: %+v", first)
	}
	for i := 0; i < 20; i++ {
		if got := Analyze(in); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d not deterministic:\n%+v\n%+v", i, first, got)
		}
	}
	if !reflect.DeepEqual(in, snapshot) {
		t.Fatalf("input mutated: %+v", in)
	}
	// Returned slices must not alias internal state.
	first[0].Identities[0] = "mallory"
	first[0].Statuses[0] = 999
	if got := Analyze(in); reflect.DeepEqual(first, got) {
		t.Fatalf("returned entry aliases internal state: %+v", got)
	}
}
