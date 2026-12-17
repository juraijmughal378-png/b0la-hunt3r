package signedurl

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 41: semicolon separators, relative presigned URLs,
// method/identity/port aggregation, extra expiry pairings
// and signature shapes, encoded separators, determinism.

func TestWave41SemicolonSeparator(t *testing.T) {
	for _, raw := range []string{
		"https://bucket.example.test/o?X-Amz-Expires=2592000;X-Amz-Signature=x",
		"https://bucket.example.test/o?X-Amz-Signature=x;X-Amz-Expires=2592000",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", raw, 200, "")})
		if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
			entries[0].MaxLifetimeSeconds != 2592000 {
			t.Errorf("%s entries = %+v, want one long-lived", raw, entries)
		}
	}
}

func TestWave41RelativeSignedURLs(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "/download/report?sig=x&expires_in=2592000", 200, ""),
		ex("alice", "GET", "https://app.example.test/api/files", 200,
			`{"url":"/download/report?sig=y&expires_in=2592000"}`),
		ex("alice", "GET", "/download/report?expires_in=2592000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived || entries[0].Hits != 2 {
		t.Fatalf("relative signed entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "report") {
		t.Fatalf("relative path leaked into detail: %s", entries[0].Detail())
	}
}

func TestWave41MethodIdentityPortAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://bucket.example.test/o?sig=x&expires_in=900", 200, ""),
		ex("alice\x00", "GET", "https://bucket.example.test:443/o?sig=x&expires_in=900", 200, ""),
		ex("alice\n# forged", "GET\x00", "https://bucket.example.test./o?sig=x&expires_in=900", 200, ""),
		ex("alice", "GET", "https://bucket.example.test:80/o?sig=x&expires_in=900", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("aggregation entries = %+v, want 2", entries)
	}
	var main *Entry
	for i := range entries {
		if entries[i].Hits == 3 {
			main = &entries[i]
		}
	}
	if main == nil {
		t.Fatalf("no 3-hit aggregated entry: %+v", entries)
	}
	for _, id := range main.Identities {
		if strings.ContainsAny(id, "\n\r\x00") {
			t.Fatalf("control character survived in identity %q", id)
		}
	}
	if strings.Contains(main.Detail(), "\n") {
		t.Fatalf("detail contains a forged line: %q", main.Detail())
	}
}

func TestWave41ExpiryPairingsAndSignatureShapes(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://cdn.example.test/o?iat=1767225600&exp=1769817600&sig=x", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived ||
		entries[0].MaxLifetimeSeconds != 2592000 {
		t.Fatalf("iat/exp entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://cdn.example.test/o?X-Goog-Date=20260101T000000Z&Expires=1769817600&X-Goog-Signature=x", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
		t.Fatalf("goog-date entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://cdn.example.test/o?token=x&expires_in=2592000", 200, ""),
		ex("alice", "GET", "https://cdn2.example.test/o?token=x", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
		t.Fatalf("token signature entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://cdn.example.test/o?sig=x%26expires_in%3D2592000", 200, ""),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictLongLived {
		t.Fatalf("encoded-separator entries = %+v", entries)
	}
}

func TestWave41DeterminismHugeAndSecret(t *testing.T) {
	secret := "s3cr3t-signature-marker"
	var b strings.Builder
	for i := 0; i < 500; i++ {
		b.WriteString(`{"url":"https://bucket.example.test/private/` + secret +
			`?X-Amz-Expires=2592000&X-Amz-Signature=` + secret + `"}`)
	}
	in := []models.Exchange{
		ex("alice", "GET", "https://app.example.test/api/files", 200, b.String()),
		ex("alice", "GET", "https://bucket.example.test/o?sig="+secret+"&expires_in=99999999999999999999999", 200, ""),
		ex("alice", "GET", "https://bucket.example.test/o?sig=%zz&expires_in=%zz", 200, ""),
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
	for _, e := range first {
		if strings.Contains(e.Detail(), secret) || strings.Contains(e.Endpoint, secret) {
			t.Fatalf("secret leaked: %+v", e)
		}
	}
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("nil input = %v", entries)
	}
}
