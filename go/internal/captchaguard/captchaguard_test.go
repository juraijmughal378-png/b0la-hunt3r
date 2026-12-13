package captchaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func exchange(method, path, reqBody, respBody string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method,
		URL: "https://app.example.test" + path, Status: 200,
		RequestBody: reqBody, ResponseBody: respBody}
}

func TestSensitiveNoCaptchaLoud(t *testing.T) {
	for _, path := range []string{
		"/login", "/user/signin", "/signup", "/register",
		"/account/recovery", "/reset-password",
		"/forgot-password", "/checkout", "/payment",
		"/otp", "/verify-email",
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", path, "", "<html><form></form></html>"),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha ||
			!entries[0].Loud {
			t.Fatalf("path %s entries = %+v", path, entries)
		}
	}
}

func TestSensitiveWithCaptchaQuiet(t *testing.T) {
	for _, marker := range []string{
		`<div class="g-recaptcha"></div>`,
		`<div class="h-captcha"></div>`,
		`<div class="cf-turnstile"></div>`,
		`<script src="https://challenges.example.test/turnstile.js"></script>`,
	} {
		entries := Analyze([]models.Exchange{
			exchange("GET", "/login", "", "<html>"+marker+"</html>"),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveWithCaptcha ||
			entries[0].Loud {
			t.Fatalf("marker %s entries = %+v", marker, entries)
		}
	}
	// Marker in the request body (submitted token field)
	// also counts.
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login",
			"user=alice&g-recaptcha-response=FAKE-TOKEN-0001",
			`{"ok":true}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveWithCaptcha {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestPasswordFormSensitiveOnAnyPath(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "/welcome", "",
			`<html><form action="/auth" method="post">`+
				`<input type="password" name="pw"></form></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha {
		t.Fatalf("entries = %+v", entries)
	}
	// Form action pointing at a sensitive path counts too.
	entries = Analyze([]models.Exchange{
		exchange("GET", "/welcome", "",
			`<html><form action="/checkout/start"></form></html>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonSensitiveAndSubstringIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("GET", "/dashboard", "", "<html>hi</html>"),
		exchange("GET", "/logins-history", "", "<html>hi</html>"),
		exchange("GET", "/payment-methods-guide", "", "<html>hi</html>"),
	})
	// /payment-methods-guide: "payment" is a hyphen
	// sub-segment, so it IS sensitive by design; the
	// other two are not.
	by := verdicts(entries)
	e, ok := by[VerdictSensitiveNoCaptcha]
	if !ok || e.Hits != 1 || e.Template != "/payment-methods-guide" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNon2xxSkipped(t *testing.T) {
	ex := exchange("GET", "/login", "", "<html></html>")
	ex.Status = 302
	if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestTokenReplayedShapeLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "/login",
			"user=alice&g-recaptcha-response=FAKE-TOKEN-AAAA", `{"ok":true}`),
		exchange("POST", "/login",
			"user=bob&g-recaptcha-response=FAKE-TOKEN-AAAA", `{"ok":true}`),
	})
	by := verdicts(entries)
	e, ok := by[VerdictTokenReplayedShape]
	if !ok || !e.Loud || e.Hits != 2 || len(e.Fields) != 1 ||
		e.Fields[0] != "g-recaptcha-response" {
		t.Fatalf("entries = %+v", entries)
	}
	if d := e.Detail(); strings.Contains(d, "FAKE-TOKEN") {
		t.Fatalf("detail leaks token: %s", d)
	}
	// Distinct tokens: no replay verdict.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login",
			"g-recaptcha-response=FAKE-TOKEN-AAAA", `{"ok":true}`),
		exchange("POST", "/login",
			"g-recaptcha-response=FAKE-TOKEN-BBBB", `{"ok":true}`),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictTokenReplayedShape]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestTokenReplayJSONAndPlaceholder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("POST", "/verify",
			`{"cf-turnstile-response":"FAKE-TOKEN-CCCC"}`, `{"ok":true}`),
		exchange("POST", "/verify",
			`{"cf-turnstile-response":"FAKE-TOKEN-CCCC"}`, `{"ok":true}`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictTokenReplayedShape]; !ok || e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// Placeholder-length values are not replay evidence.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", "h-captcha-response=test", `{"ok":true}`),
		exchange("POST", "/login", "h-captcha-response=test", `{"ok":true}`),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictTokenReplayedShape]; ok {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndSort(t *testing.T) {
	bob := exchange("GET", "/login", "", "<html></html>")
	bob.IdentityLabel = "bob"
	entries := Analyze([]models.Exchange{
		exchange("GET", "/signup", "",
			`<html><div class="g-recaptcha"></div></html>`),
		exchange("GET", "/login", "", "<html></html>"),
		bob,
	})
	if len(entries) != 2 || !entries[0].Loud || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictSensitiveNoCaptcha, VerdictSensitiveWithCaptcha,
		VerdictTokenReplayedShape,
	} {
		e := Entry{Template: "/login", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 2, Statuses: []int{200},
			Fields: []string{"g-recaptcha-response"}}
		if d := e.Detail(); !strings.Contains(d, "/login") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	loud := Entry{Template: "/login", Method: "GET",
		Verdict: VerdictSensitiveNoCaptcha, Loud: true,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := loud.Detail(); !strings.Contains(d, "signal only") ||
		!strings.Contains(d, "fix") {
		t.Fatalf("loud detail = %s", d)
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
