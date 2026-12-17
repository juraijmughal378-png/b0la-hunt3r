package contenttypeguard

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 44: padding/injection, abrupt comment closes,
// comment-prefix sniff cost, declared-type spellings,
// JSON boundaries + determinism/secrets.

func TestWave44IdentityMethodTemplatePadding(t *testing.T) {
	var exchanges []models.Exchange
	for _, tc := range []struct{ identity, method string }{
		{" alice ", "G ET"}, {"alice\nFAKE", "get"},
		{"alice\u200b", " GET\t"}, {"", "GET"},
	} {
		ex := page("https://app.example.test/x/%0aFAKE",
			"<html>hi</html>", "text/plain; charset=utf-8")
		ex.IdentityLabel, ex.Method = tc.identity, tc.method
		exchanges = append(exchanges, ex)
	}
	entries := Analyze(exchanges)
	e, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]
	if !ok || e.Hits != 4 || e.Method != "GET" ||
		!reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.ContainsAny(e.Template+e.Detail(), "\n\r") {
		t.Fatalf("injection: template %q detail %q", e.Template, e.Detail())
	}
}

func TestWave44AbruptCommentAndMarkupShapes(t *testing.T) {
	for _, body := range []string{
		"<!--><html>hi</html>",
		"<!-- --!><html>hi</html>",
		"<!--x--><!--><script>alert(1)</script>",
		"<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01//EN\" " +
			"\"http://www.w3.org/TR/html4/strict.dtd\"><html></html>",
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/u", body, "text/plain; charset=utf-8"),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
			t.Errorf("body %q: entries = %+v, want loud html", body, entries)
		}
	}
	// XML prolog + svg declared as svg matches; as plain is loud.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/i", `<?xml version="1.0"?><svg></svg>`,
			"image/svg+xml"),
	})
	if _, ok := verdicts(entries)[VerdictTypeMatchesBody]; !ok {
		t.Fatalf("svg prolog: %+v", entries)
	}
}

func TestWave44ManyCommentsSniffBounded(t *testing.T) {
	body := strings.Repeat("<!--x-->", 28000) + "<html>hi</html>"
	start := time.Now()
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/u", body, "text/plain; charset=utf-8"),
	})
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("sniffing comment prefix took %v (quadratic?)", elapsed)
	}
	if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
		t.Fatalf("entries = %+v, want loud html", entries)
	}
}

func TestWave44DeclaredTypeSpellings(t *testing.T) {
	// Case/space/quoted charset spellings match cleanly.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/", "<html></html>",
			` TEXT/HTML ; CHARSET = "utf-8" `),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTypeMatchesBody {
		t.Fatalf("entries = %+v", entries)
	}
	// A charset-looking string inside another quoted
	// parameter is not a charset parameter.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/", "plain words",
			`text/plain; boundary=";charset=utf-8"`),
	})
	if _, ok := verdicts(entries)[VerdictMissingCharset]; !ok {
		t.Fatalf("quoted boundary charset: %+v", entries)
	}
	// Lookalike media types are not html.
	for _, ct := range []string{"text/htmlx", "text/html/", "x-text/html"} {
		entries = Analyze([]models.Exchange{
			page("https://app.example.test/", "<html></html>", ct),
		})
		if _, ok := verdicts(entries)[VerdictHTMLBodyNonHTMLType]; !ok {
			t.Errorf("ct %q: %+v, want loud", ct, entries)
		}
	}
}

func TestWave44JSONBoundariesDeterminismSecrets(t *testing.T) {
	secret := "SECRETTOKENVALUE1234567890"
	exchanges := []models.Exchange{
		page("https://api.example.test/a", `{"a":1} trailing`, "text/html; charset=utf-8"),
		page("https://api.example.test/b", "<html>"+secret+"</html>",
			"text/plain; charset=utf-8"),
		page("https://api.example.test/c",
			`{"a":"`+strings.Repeat("x", 300000), "application/json"),
	}
	entries := Analyze(exchanges)
	by := verdicts(entries)
	if _, ok := by[VerdictNonHTMLBodyHTMLType]; !ok {
		t.Fatalf("json+trailing as html: %+v", entries)
	}
	if _, ok := by[VerdictTypeMatchesBody]; !ok {
		t.Fatalf("truncated json as json: %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), secret) {
			t.Fatalf("detail leaks body: %q", e.Detail())
		}
	}
	reversed := []models.Exchange{exchanges[2], exchanges[1], exchanges[0]}
	if !reflect.DeepEqual(entries, Analyze(reversed)) {
		t.Fatalf("not deterministic")
	}
	if got := Analyze(nil); len(got) != 0 {
		t.Fatalf("nil input: %+v", got)
	}
}
