package errorleak

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32: decoded error bodies, wider internal-host/version
// shapes with benign near misses, status bounds, template
// hygiene, body bound, and secrets named by shape never value.

func TestWave32DecodedBodiesMatch(t *testing.T) {
	cases := []struct{ body, category string }{
		{`{"error":"Traceback \u0028most recent call last\u0029:"}`, CategoryStackTrace},
		{`error: nginx&#47;1.24.0`, CategoryVersionBanner},
		{`{"error":"ORA\u002d00942 table missing"}`, CategorySQLError},
	}
	for _, tc := range cases {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, tc.body)}))
		if e.Categories[tc.category] != 1 || e.Verdict != VerdictLeak {
			t.Errorf("decoded body %q: %+v", tc.body, e)
		}
	}
}

func TestWave32InternalHostAndVersionShapes(t *testing.T) {
	leaks := []struct{ body, category string }{
		{"dial tcp [fd00::1]:5432: connect: refused", CategoryInternalHost},
		{"dial tcp [fe80::1]:6379 failed", CategoryInternalHost},
		{"could not connect to 100.64.1.20:3306", CategoryInternalHost},
		{"could not connect to 169.254.1.20:3306", CategoryInternalHost},
		{"dial db-primary.home.arpa:5432 failed", CategoryInternalHost},
		{"Python/3.11.4 server error", CategoryVersionBanner},
		{"OpenSSL 3.0.2 handshake failure", CategoryVersionBanner},
		{`relation "order items" does not exist`, CategorySQLError},
		{`error in \\fileserver\share\app\config.php on line 3`, CategoryFilePath},
	}
	for _, tc := range leaks {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, tc.body)}))
		if e.Categories[tc.category] != 1 {
			t.Errorf("body %q: categories %v, want %s", tc.body, e.Categories, tc.category)
		}
	}
	quiet := []string{
		"dial tcp [2606:4700:4700::1111]:443 failed",
		"could not connect to 8.8.8.8:53",
		"host example.com:443 is down",
		"Python is a language",
		"OpenSSL handshake failure",
	}
	for _, body := range quiet {
		e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, body)}))
		if e.Verdict != VerdictGeneric || len(e.Categories) != 0 {
			t.Errorf("benign body %q flagged %+v", body, e)
		}
	}
}

func TestWave32StatusAndBodyBounds(t *testing.T) {
	for _, status := range []int{600, 999, 10000} {
		if entries := Analyze([]models.Exchange{
			ex("http://lab/api/x", status, "Traceback (most recent call last):"),
		}); len(entries) != 0 {
			t.Errorf("status %d flagged %+v", status, entries)
		}
	}
	big := strings.Repeat("x", (1<<20)+10) + " Traceback (most recent call last):"
	e := only(t, Analyze([]models.Exchange{ex("http://lab/api/x", 500, big)}))
	if e.Verdict != VerdictGeneric {
		t.Fatalf("signature beyond scan bound flagged %+v", e)
	}
}

func TestWave32SecretsNamedNeverValued(t *testing.T) {
	secret := "hunter2secretpw"
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
	e := only(t, Analyze([]models.Exchange{
		ex("http://user:"+secret+"@lab/api/reset/"+jwt+"?token="+secret, 500,
			"Traceback (most recent call last): password="+secret+" Authorization: Bearer "+jwt),
	}))
	rendered := fmt.Sprintf("%+v %s", e, e.Detail())
	if strings.Contains(rendered, secret) || strings.Contains(rendered, "eyJ") ||
		strings.Contains(rendered, "Traceback") {
		t.Fatalf("secret/body leaked: %s", rendered)
	}
	if e.Categories[CategoryStackTrace] != 1 {
		t.Fatalf("categories = %v", e.Categories)
	}
}

func TestWave32TemplateHygieneDeterminism(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("http://lab/api/x%0aforged?token=secretpw", 500, `{"error":"x"}`),
		ex("http://user:secretpw@lab/api/xforged", 500, `{"error":"x"}`),
	})
	if len(entries) != 1 || entries[0].ErrorHits != 2 ||
		strings.Contains(entries[0].Template, "\n") ||
		strings.Contains(entries[0].Detail(), "secretpw") {
		t.Fatalf("template hygiene: %+v", entries)
	}
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %#v", got)
	}
	input := []models.Exchange{
		ex("http://lab/b", 500, "goroutine 1 [running]:"),
		ex("http://lab/a", 404, `{"error":"not found"}`),
	}
	if !reflect.DeepEqual(Analyze(input), Analyze([]models.Exchange{input[1], input[0]})) {
		t.Fatal("order-dependent output")
	}
	_ = Analyze([]models.Exchange{ex("://bad", 500, "\xff\xfe")})
}
