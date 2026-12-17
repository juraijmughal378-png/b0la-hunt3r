package loginform

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 32: loopback spellings are not loud cleartext, enumerated
// attributes match as browsers match them, inert containers stay
// inert, and identity/method/template padding cannot split
// aggregation or inject detail lines.

func w32Page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func w32Verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func TestWave32LoopbackNotLoud(t *testing.T) {
	form := `<form method="post" action="/login"><input type="password" autocomplete="off"></form>`
	for _, page := range []string{
		"http://127.0.0.1/login", "http://127.1/login",
		"http://2130706433/login", "http://0x7f000001/login",
		"http://[::1]/login", "http://localhost./login",
		"http://app.localhost/login",
	} {
		by := w32Verdicts(Analyze([]models.Exchange{w32Page(page, form)}))
		if _, ok := by[VerdictPasswordOverHTTP]; ok {
			t.Errorf("loopback %s loud over-http: %+v", page, by)
		}
		if _, ok := by[VerdictPasswordForm]; !ok {
			t.Errorf("loopback %s missing quiet inventory: %+v", page, by)
		}
	}
	by := w32Verdicts(Analyze([]models.Exchange{w32Page("http://app.example.test/login", form)}))
	if _, ok := by[VerdictPasswordOverHTTP]; !ok {
		t.Errorf("public http not loud: %+v", by)
	}
	by = w32Verdicts(Analyze([]models.Exchange{w32Page("https://app.example.test/login",
		`<form method="post" action="http://127.0.0.1:8080/login"><input type="password" autocomplete="off"></form>`)}))
	if _, ok := by[VerdictCrossOriginAction]; !ok {
		t.Errorf("https to loopback not cross-origin: %+v", by)
	}
	if _, ok := by[VerdictActionDowngrade]; ok {
		t.Errorf("https to loopback counted downgrade: %+v", by)
	}
	by = w32Verdicts(Analyze([]models.Exchange{w32Page("http://127.0.0.1/login",
		`<form method="post" action="http://evil.example.net/login"><input type="password" autocomplete="off"></form>`)}))
	if _, ok := by[VerdictPasswordOverHTTP]; !ok {
		t.Errorf("loopback to public http not loud: %+v", by)
	}
}

func TestWave32EnumeratedBaseFieldsetNoscript(t *testing.T) {
	for _, method := range []string{" post ", " dialog ", "POST "} {
		body := `<form method="` + method + `"><input type="password" autocomplete="off"></form>`
		by := w32Verdicts(Analyze([]models.Exchange{w32Page("https://app.example.test/login", body)}))
		if _, ok := by[VerdictPasswordViaGET]; !ok {
			t.Errorf("method %q not GET: %+v", method, by)
		}
	}
	body := `<base href=""><base href="http://evil.example.net/">` +
		`<form method="post" action="login"><input type="password" autocomplete="off"></form>`
	by := w32Verdicts(Analyze([]models.Exchange{w32Page("https://app.example.test/login", body)}))
	if _, ok := by[VerdictCrossOriginAction]; ok {
		t.Errorf("second base convicted: %+v", by)
	}
	disabled := `<form method="post" action="https://evil.example.net/x"><fieldset disabled>` +
		`<input type="password" autocomplete="off"></fieldset></form>`
	if got := Analyze([]models.Exchange{w32Page("https://app.example.test/login", disabled)}); len(got) != 0 {
		t.Errorf("fieldset-disabled password flagged %+v", got)
	}
	legend := `<form method="post"><fieldset disabled><legend>` +
		`<input type="password" autocomplete="off"></legend></fieldset></form>`
	by = w32Verdicts(Analyze([]models.Exchange{w32Page("https://app.example.test/login", legend)}))
	if _, ok := by[VerdictPasswordForm]; !ok {
		t.Errorf("legend exception password missing: %+v", by)
	}
	for _, body := range []string{
		`<noscript><form method="get"><input type="password"></form></noscript>`,
		`<textarea><form method="get"><input type="password"></form></textarea>`,
		`<title><form method="get"><input type="password"></form></title>`,
	} {
		if got := Analyze([]models.Exchange{w32Page("https://app.example.test/login", body)}); len(got) != 0 {
			t.Errorf("inert container flagged %q: %+v", body, got)
		}
	}
}

func TestWave32QualifiedAndPercentHostSpellings(t *testing.T) {
	for _, action := range []string{
		"HtTpS://APP.example.test:0443/login",
		"https://app.example.test./login",
		"https://app.example.test%2e/login",
		"https://user:secretpw@app.example.test/login?token=secretpw",
	} {
		body := `<form method="post" action="` + action + `"><input type="password" autocomplete="off"></form>`
		entries := Analyze([]models.Exchange{w32Page("https://app.example.test/login", body)})
		by := w32Verdicts(entries)
		if _, ok := by[VerdictCrossOriginAction]; ok {
			t.Errorf("action %s convicted cross-origin: %+v", action, by)
		}
		for _, e := range entries {
			if strings.Contains(e.Detail(), "secretpw") {
				t.Errorf("action %s leaked userinfo/query: %q", action, e.Detail())
			}
		}
	}
	by := w32Verdicts(Analyze([]models.Exchange{w32Page("https://app.example.test%2e/login",
		`<form method="post" action="http://evil.example.net/x"><input type="password" autocomplete="off"></form>`)}))
	if _, ok := by[VerdictPasswordOverHTTP]; !ok {
		t.Errorf("percent host page skipped: %+v", by)
	}
}

func TestWave32IdentityMethodTemplateHygiene(t *testing.T) {
	body := `<form method="post"><input type="password" autocomplete="off"></form>`
	entries := Analyze([]models.Exchange{
		{IdentityLabel: " alice\n", Method: " get\n", Status: 200,
			URL: "https://app.example.test/login%0aforged?token=secretpw", ResponseBody: body},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://user:secretpw@app.example.test/loginforged", ResponseBody: body},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].Method != "GET" || strings.Contains(entries[0].Detail(), "\n") ||
		strings.Contains(entries[0].Detail(), "secretpw") {
		t.Fatalf("aggregation/hygiene: %+v", entries)
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123"
	entries = Analyze([]models.Exchange{w32Page("https://app.example.test/reset/"+jwt, body)})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "eyJ") {
		t.Fatalf("jwt template leaked: %+v", entries)
	}
}

func TestWave32DeterministicAndMalformed(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("nil = %#v", got)
	}
	for _, ex := range []models.Exchange{
		{IdentityLabel: "a", Method: "GET", Status: 200, URL: "://bad", ResponseBody: "<form>"},
		{IdentityLabel: "a", Method: "GET", Status: 200, URL: "https://app.example.test/", ResponseBody: ""},
		{IdentityLabel: "a", Method: "GET", Status: 404, URL: "https://app.example.test/",
			ResponseBody: `<form method="get"><input type="password"></form>`},
		{IdentityLabel: "a", Method: "GET", Status: 200, URL: "https://app.example.test/",
			ResponseBody: "\xff\xfe<form method=get><input type=password"},
	} {
		_ = Analyze([]models.Exchange{ex})
	}
	input := []models.Exchange{
		w32Page("https://app.example.test/b", `<form method="get"><input type="password"></form>`),
		w32Page("https://app.example.test/a", `<form method="post"><input type="password" autocomplete="off"></form>`),
	}
	first := Analyze(input)
	reversed := Analyze([]models.Exchange{input[1], input[0]})
	if !reflect.DeepEqual(first, reversed) {
		t.Fatalf("order-dependent:\n%+v\n%+v", first, reversed)
	}
}
