package recovery

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave59Ex(id, method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method,
		URL: url, Status: status, ResponseBody: body}
}

func TestWave59LoopbackAndPortGrouping(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://localhost/reset", 200, ""),
		wave59Ex("bob", "GET", "https://127.0.0.1/reset", 404, ""),
	})
	if len(out) != 1 || out[0].Verdict != VerdictEnumerationSplit {
		t.Fatalf("loopback split: %+v", out)
	}
	out = Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "http://app.example.test:443/reset", 200, ""),
		wave59Ex("bob", "GET", "http://app.example.test/reset", 404, ""),
	})
	if len(out) != 2 {
		t.Fatalf("scheme-blind port merge: %+v", out)
	}
	out = Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://%61pp.example.test/reset?token=abc123", 200, ""),
	})
	if len(out) != 1 || out[0].Verdict != VerdictResetTokenInURL {
		t.Fatalf("percent host: %+v", out)
	}
}

func TestWave59TokenParamSpellings(t *testing.T) {
	for _, url := range []string{
		"https://app.example.test/reset?token=abc123&x=%zz",
		"https://app.example.test/reset?token[]=abc123",
		"https://app.example.test/reset?a=1;token=abc123",
		"https://app.example.test/reset?%20token%20=abc123",
	} {
		out := Analyze([]models.Exchange{wave59Ex("alice", "GET", url, 200, "")})
		if len(out) != 1 || out[0].Verdict != VerdictResetTokenInURL {
			t.Fatalf("%s -> %+v", url, out)
		}
		if strings.Contains(out[0].Detail(), "abc123") {
			t.Fatalf("token leaked: %q", out[0].Detail())
		}
	}
}

func TestWave59IdentityMethodNormalisation(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex("alice\nFAKE", " get ", "https://app.example.test/reset", 200, ""),
		wave59Ex("alice", "GET", "https://app.example.test/reset", 404, ""),
	})
	if len(out) != 1 || out[0].Verdict == VerdictEnumerationSplit ||
		len(out[0].Identities) != 1 || out[0].Identities[0] != "alice" {
		t.Fatalf("identity fabrication: %+v", out)
	}
	if strings.Contains(out[0].Detail(), "\n") {
		t.Fatalf("injection: %q", out[0].Detail())
	}
	out = Analyze([]models.Exchange{
		wave59Ex("alice", "GET2", "https://app.example.test/reset", 200, ""),
	})
	if len(out) != 1 || out[0].Method != "GET2" {
		t.Fatalf("method digit stripped: %+v", out)
	}
}

func TestWave59ResponseTokenShapes(t *testing.T) {
	out := Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://app.example.test/reset", 200,
			`{"token":[123456]}`),
	})
	if len(out) != 1 || out[0].Verdict != VerdictResetTokenInResponse {
		t.Fatalf("array number token: %+v", out)
	}
	out = Analyze([]models.Exchange{
		wave59Ex("alice", "GET", "https://app.example.test/reset/a%0aFAKE", 200, ""),
	})
	if len(out) != 1 || strings.Contains(out[0].Endpoint, "\n") ||
		strings.Contains(out[0].Detail(), "\n") {
		t.Fatalf("template injection: %+v", out)
	}
}

func TestWave59DeterminismHugeMalformed(t *testing.T) {
	ex := []models.Exchange{
		wave59Ex("bob", "GET", "https://app.example.test/reset?token=abc123", 200,
			strings.Repeat("x", 1<<20)),
		wave59Ex("alice", "GET", "https://app.example.test/reset", 404, ""),
	}
	first, second := Analyze(ex), Analyze(ex)
	if len(first) != 1 || first[0].Detail() != second[0].Detail() {
		t.Fatalf("determinism: %+v vs %+v", first, second)
	}
	for _, url := range []string{"", "://bad", "https://app.example.test/%zz/reset"} {
		_ = Analyze([]models.Exchange{wave59Ex("alice", "GET", url, 200, "")})
	}
}
