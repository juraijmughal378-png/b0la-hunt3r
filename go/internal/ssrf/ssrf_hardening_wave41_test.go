package ssrf

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41: percent-encoded hosts, reserved/compatible IP
// ranges, scheme-less endpoints, secret-shaped parameter
// names, double-encoded values and numeric JSON hosts.

func wave41Verdict(t *testing.T, value string) string {
	t.Helper()
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200, hardeningBody(value)),
	})
	if len(entries) != 1 {
		return ""
	}
	return entries[0].Verdict
}

func TestWave41PercentEncodedHosts(t *testing.T) {
	for value, want := range map[string]string{
		"http://%31%32%37.0.0.1/admin":        VerdictInternalHostReferenced,
		"http://127%2e0%2e0%2e1/admin":        VerdictInternalHostReferenced,
		"http://%31%36%39.254.169.254/latest": VerdictMetadataEndpointReferenced,
		"http://example%2ecom/":               VerdictURLParamServed,
		"http://localhost%2e/admin":           VerdictInternalHostReferenced,
	} {
		if got := wave41Verdict(t, value); got != want {
			t.Errorf("%s verdict = %q, want %q", value, got, want)
		}
	}
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"host":"%31%32%37.0.0.1"}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInternalHostReferenced {
		t.Fatalf("bare encoded host entries = %+v", entries)
	}
}

func TestWave41ReservedAndCompatibleRanges(t *testing.T) {
	for _, value := range []string{
		"http://[::127.0.0.1]/admin",
		"http://[::7f00:1]/admin",
		"http://100.64.0.1/admin",
		"http://198.18.0.1/admin",
		"http://240.0.0.1/admin",
		"http://192.0.0.1/admin",
		"http://[64:ff9b::a9fe:a9fe]/latest/",
	} {
		if got := wave41Verdict(t, value); got != VerdictInternalHostReferenced &&
			got != VerdictMetadataEndpointReferenced {
			t.Errorf("%s verdict = %q, want internal/metadata", value, got)
		}
	}
	for _, value := range []string{
		"http://8.8.8.8/", "http://[2606:4700:4700::1111]/",
		"http://100.128.0.1/", "http://198.20.0.1/",
	} {
		if got := wave41Verdict(t, value); got != VerdictURLParamServed {
			t.Errorf("%s verdict = %q, want %q", value, got, VerdictURLParamServed)
		}
	}
}

func TestWave41SchemeLessEndpointAndIdentityControl(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange(" alice ", "GET", "//app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice\x00", "GET", "//app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice\n# forged", "GET", "//app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
	}))
	if entry.Endpoint != "//app.example.com/fetch" {
		t.Fatalf("scheme-less endpoint = %q", entry.Endpoint)
	}
	if entry.Hits != 3 {
		t.Fatalf("hits = %d, want 3", entry.Hits)
	}
	for _, id := range entry.Identities {
		if strings.ContainsAny(id, "\n\r\x00") {
			t.Fatalf("control character survived in identity %q", id)
		}
	}
	if strings.Contains(entry.Detail(), "\n") {
		t.Fatalf("detail contains a forged line: %q", entry.Detail())
	}
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET", "https://app.example.com:80/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "GET", "https://app.example.com:443/fetch?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("port spellings grouped wrongly: %+v", entries)
	}
}

func TestWave41SecretShapedParamNameNotLeaked(t *testing.T) {
	secret := "sk-live-9f3ac21e77b04d2aa91c55e0deadbeef"
	entries := Analyze([]models.Exchange{
		exchange("alice", "GET",
			"https://app.example.com/fetch?"+secret+"=http://127.0.0.1/admin", 200, ""),
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"`+secret+`url":"http://127.0.0.1/admin"}`),
	})
	if len(entries) == 0 {
		t.Fatalf("secret-named params dropped entirely, want folded entries")
	}
	for _, e := range entries {
		if strings.Contains(e.Param, "9f3ac21e") || strings.Contains(e.Detail(), "9f3ac21e") {
			t.Fatalf("secret-shaped param name leaked: %+v", e)
		}
	}
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"profile_image_url":"http://127.0.0.1/a.png"}`),
	}))
	if entry.Param != "profileimageurl" {
		t.Fatalf("ordinary param name = %q", entry.Param)
	}
}

func TestWave41DoubleEncodedAndNumericHost(t *testing.T) {
	if got := wave41Verdict(t, "http%253A%252F%252F127.0.0.1%252Fadmin"); got != VerdictInternalHostReferenced {
		t.Errorf("double-encoded value verdict = %q, want %q", got, VerdictInternalHostReferenced)
	}
	if got := wave41Verdict(t, "http%253A%252F%252Fexample.com%252F"); got != VerdictURLParamServed {
		t.Errorf("double-encoded external verdict = %q, want %q", got, VerdictURLParamServed)
	}
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"host":2130706433}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInternalHostReferenced {
		t.Fatalf("numeric host entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			`{"feed":2130706433,"count":42}`),
	})
	if len(entries) != 0 {
		t.Fatalf("weak numeric fields minted entries: %+v", entries)
	}
	in := []models.Exchange{
		exchange("bob", "GET", "https://b.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice", "POST", "https://a.example.com/proxy", 403, `{"url":"https://example.net/"}`),
	}
	snapshot := make([]models.Exchange, len(in))
	copy(snapshot, in)
	first := Analyze(in)
	for i := 0; i < 10; i++ {
		if got := Analyze(in); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d not deterministic", i)
		}
	}
	if !reflect.DeepEqual(in, snapshot) {
		t.Fatalf("input mutated")
	}
}
