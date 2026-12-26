package credentialguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-26: cross-origin pooling, window-chain
// disguises, string-eval execution, and hand-built entry
// fields carrying secret material into Detail.

func TestReview20261226CrossOriginNotPooled(t *testing.T) {
	body := `<script>navigator.credentials.get({password:true})</script>`
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
		page("https://other.example.test/login", body),
		page("https://app.example.test:8443/login", body),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v, want 3 unpooled origins", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || e.Verdict != VerdictGet {
			t.Fatalf("entry = %+v, want 1 hit get", e)
		}
	}
	// Positive control: same-origin spellings pool.
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
		page("https://APP.example.test.:443/login", body),
	})
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("same-origin entries = %+v, want 1 pooled, 2 hits", entries)
	}
}

func TestReview20261226WindowChainDisguises(t *testing.T) {
	for _, body := range []string{
		`<script>top.navigator.credentials.get({password:true})</script>`,
		`<script>parent.navigator.credentials.get({password:true})</script>`,
		`<script>globalThis.window.navigator.credentials.get({password:true})</script>`,
		`<script>document.defaultView.navigator.credentials.get({password:true})</script>`,
		`<script>top.navigator.credentials.store(new top.PasswordCredential({id:"u",password:"p"}))</script>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/login", body),
		})
		if len(entries) != 1 {
			t.Fatalf("body %s: entries = %+v, want 1", body, entries)
		}
		if strings.Contains(entries[0].Detail(), `"p"`) {
			t.Fatalf("detail leaks password: %s", entries[0].Detail())
		}
	}
	// Negative control: a lookalike object chain is not
	// the browser global.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>foo.top.navigator.credentials.get({password:true})</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("lookalike chain inventoried: %+v", entries)
	}
}

func TestReview20261226StringEvalExecution(t *testing.T) {
	for _, body := range []string{
		`<script>eval("navigator.credentials.get({password:true})")</script>`,
		`<script>new Function("return navigator.credentials.get({password:true})")()</script>`,
		`<script>setTimeout("navigator.credentials.get({password:true})", 0)</script>`,
	} {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/login", body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictGet ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" {
			t.Fatalf("body %s: entries = %+v, want get:password", body, entries)
		}
	}
	// Negative control: the same text in a plain string
	// is inert and stays unflagged.
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>var s = "navigator.credentials.get({password:true})";</script>`),
	})
	if len(entries) != 0 {
		t.Fatalf("inert string inventoried: %+v", entries)
	}
}

func TestReview20261226HandBuiltEntrySecretFields(t *testing.T) {
	secret := "Zq9W8e7R6t5Y4u3I2o1P0aSdF"
	e := Entry{
		Template: "/login", Method: secret,
		Verdict: VerdictGet, Identities: []string{secret},
		Hits: 1, Statuses: []int{200},
		Shapes: []string{"credentials.get:" + secret},
	}
	if strings.Contains(e.Detail(), secret) {
		t.Fatalf("detail leaks secret field: %s", e.Detail())
	}
	// Positive control: a genuine entry renders intact.
	e = Entry{
		Template: "/login", Method: "GET",
		Verdict: VerdictGet, Identities: []string{"alice"},
		Hits: 1, Statuses: []int{200},
		Shapes: []string{"credentials.get:password"},
	}
	detail := e.Detail()
	if !strings.Contains(detail, "GET /login") ||
		!strings.Contains(detail, "credentials.get:password") ||
		!strings.Contains(detail, "alice") {
		t.Fatalf("genuine detail mangled: %s", detail)
	}
}
