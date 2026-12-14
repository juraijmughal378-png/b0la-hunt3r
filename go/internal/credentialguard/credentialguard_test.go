package credentialguard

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

func page(rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: rawURL, ResponseBody: body}
}

func TestPasswordCredentialStoreQuietNoValueLeak(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>navigator.credentials.store(new PasswordCredential(`+
				`{id: "sample-user", password: "sample-password-value"}))</script>`),
	})
	// One logical store, counted once — the construction
	// inside the store call is not double-counted.
	if len(entries) != 1 || entries[0].Verdict != VerdictPasswordCredential ||
		entries[0].Loud || entries[0].Hits != 1 ||
		entries[0].Shapes[0] != "credentials.store:password-credential" {
		t.Fatalf("entries = %+v", entries)
	}
	for _, leak := range []string{"sample-user", "sample-password-value"} {
		if strings.Contains(entries[0].Detail(), leak) {
			t.Fatalf("detail leaks %q: %s", leak, entries[0].Detail())
		}
	}
}

func TestFederatedCrossOriginQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>navigator.credentials.get({federated: {providers: `+
				`["https://idp.example.test"]}})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin ||
		entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "idp.example") {
		t.Fatalf("detail leaks provider host: %s", entries[0].Detail())
	}
}

func TestHTTPPageLoudShapePreserved(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("http://app.example.test/login",
			`<script>navigator.credentials.get({password: true})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInsecureContext ||
		!entries[0].Loud ||
		entries[0].Shapes[0] != "credentials.get:password" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestGetKindsAndGenericStoreQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>navigator.credentials.get({publicKey: opts});`+
				`navigator.credentials.store(cred)</script>`),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictGet]; !ok || e.Loud ||
		e.Shapes[0] != "credentials.get:public-key" {
		t.Fatalf("entries = %+v", entries)
	}
	if e, ok := by[VerdictStore]; !ok || e.Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestStandaloneConstructsQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>const c = new FederatedCredential(`+
				`{id: "sample-user", provider: "https://idp.example.test"})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin ||
		entries[0].Shapes[0] != "construct:federated-cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	body := `<script>navigator.credentials.get({password: true})</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL: "https://app.example.test/login", ResponseBody: body},
	})
	if e := verdicts(entries)[VerdictGet]; e.Hits != 2 ||
		len(e.Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictInsecureContext, VerdictPasswordCredential,
		VerdictFederatedCrossOrigin, VerdictFederatedCredential,
		VerdictGet, VerdictStore,
	} {
		e := Entry{Template: "/login", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"credentials.get:password"}}
		if d := e.Detail(); !strings.Contains(d, "/login") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/login"); got != "/users/{id}/login" {
		t.Fatalf("templateOf = %q", got)
	}
}
