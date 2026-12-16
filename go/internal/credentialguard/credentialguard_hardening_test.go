package credentialguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func hardAnalyze(url, body string) []Entry {
	return Analyze([]models.Exchange{page(url, body)})
}

// Quoted/commented code is inert; a string or lookalike
// identifier naming PasswordCredential is not a password
// credential; a 'password' string value or password:false
// does not request a password credential.
func TestHardeningQuotedAndLookalikesInert(t *testing.T) {
	bodies := []string{
		`<!-- <script>navigator.credentials.get({password:true})</script> -->`,
		`<script>// navigator.credentials.store(new PasswordCredential(x))
var s = "new FederatedCredential({provider:'https://evil.example.test'})";</script>`,
		`<p>navigator.credentials.get({password:true})</p>`,
	}
	for _, body := range bodies {
		if entries := hardAnalyze("http://app.example.test/x", body); len(entries) != 0 {
			t.Fatalf("%q: entries = %+v, want none", body, entries)
		}
	}
	generic := []string{
		`<script>navigator.credentials.store("PasswordCredential")</script>`,
		`<script>navigator.credentials.store(myPasswordCredential)</script>`,
		`<script>navigator.credentials.store(cred /* PasswordCredential */)</script>`,
	}
	for _, body := range generic {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictStore {
			t.Fatalf("%q: entries = %+v, want generic store", body, entries)
		}
	}
	for _, body := range []string{
		`<script>navigator.credentials.get({note:'password'})</script>`,
		`<script>navigator.credentials.get({password:false})</script>`,
	} {
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:generic" {
			t.Fatalf("%q: entries = %+v, want generic get", body, entries)
		}
	}
	// A quoted key is still a key.
	entries := hardAnalyze("https://app.example.test/x",
		`<script>navigator.credentials.get({'password':true,"publicKey":{}})</script>`)
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("quoted keys entries = %+v", entries)
	}
}

// Bracket/optional/escaped forms and window-qualified
// constructors are the same API; only the provider field
// decides cross-origin — a cross-origin iconURL does not.
func TestHardeningBracketOptionalAndProviderField(t *testing.T) {
	body := `<script>` +
		`navigator['credentials'].get({publicKey:{}});` +
		`navigator.credentials?.store(new PasswordCredential({id:'a',password:'b'}));` +
		`navigator.credenti\u0061ls.get({password:true});` +
		`</script>`
	entries := hardAnalyze("https://app.example.test/x", body)
	by := verdicts(entries)
	if by[VerdictGet].Hits != 2 || by[VerdictPasswordCredential].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	cross := hardAnalyze("https://app.example.test/x",
		`<script>new window.FederatedCredential({id:'a',provider:'https://idp.example.test',iconURL:'https://cdn.example.test/i.png'})</script>`)
	if len(cross) != 1 || cross[0].Verdict != VerdictFederatedCrossOrigin {
		t.Fatalf("cross entries = %+v", cross)
	}
	same := hardAnalyze("https://app.example.test/x",
		`<script>new FederatedCredential({id:'a',provider:'https://app.example.test',iconURL:'https://cdn.example.test/i.png'})</script>`)
	if len(same) != 1 || same[0].Verdict != VerdictFederatedCredential {
		t.Fatalf("same entries = %+v, want same-origin federated", same)
	}
}

// Provider URLs resolve as browsers resolve them: default
// ports (incl. leading zeros) and a trailing dot are the
// same origin; backslash authorities and protocol-relative
// providers reach the other origin.
func TestHardeningProviderURLResolution(t *testing.T) {
	same := []string{
		`https://app.example.test:0443/idp`,
		`https://app.example.test./idp`,
		`https://APP.example.test/idp`,
	}
	for _, provider := range same {
		body := `<script>new FederatedCredential({id:'a',provider:'` + provider + `'})</script>`
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCredential {
			t.Fatalf("%s entries = %+v, want same-origin", provider, entries)
		}
	}
	cross := []string{
		`https:\\evil.example.test\idp`,
		`//evil.example.test/idp`,
		`https://app.example.test@evil.example.test/idp`,
	}
	for _, provider := range cross {
		body := `<script>navigator.credentials.get({federated:{providers:['` + provider + `']}})</script>`
		entries := hardAnalyze("https://app.example.test/x", body)
		if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin {
			t.Fatalf("%s entries = %+v, want cross-origin", provider, entries)
		}
	}
}

// Loopback secure contexts cover 127/8 and trailing-dot
// localhost; NBSP separates tokens; huge bodies aggregate.
func TestHardeningLoopbackUnicodeHuge(t *testing.T) {
	for _, u := range []string{"http://127.0.0.2/x", "http://localhost./x"} {
		entries := hardAnalyze(u, `<script>navigator.credentials.get({password:true})</script>`)
		if len(entries) != 1 || entries[0].Loud {
			t.Fatalf("%s entries = %+v, want quiet", u, entries)
		}
	}
	body := "<script>navigator\u00a0.\u00a0credentials\u00a0.\u00a0get({password:true})</script>"
	if entries := hardAnalyze("https://app.example.test/x", body); len(entries) != 1 {
		t.Fatalf("nbsp entries = %+v", entries)
	}
	huge := "<script>" + strings.Repeat("var x=1;", 20000) +
		strings.Repeat("navigator.credentials.get({password:true});", 30) + "</script>"
	entries := hardAnalyze("https://app.example.test/x", huge)
	if len(entries) != 1 || entries[0].Hits != 30 {
		t.Fatalf("huge entries = %+v", entries)
	}
}

// Quoted provider keys, shorthand get keys, template
// interpolation and regex/division lexing.
func TestHardeningLexerAndKeyEdges(t *testing.T) {
	entries := hardAnalyze("https://app.example.test/x",
		`<script>new FederatedCredential({id:'a','provider':'https://idp.example.test'})</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin {
		t.Fatalf("quoted provider entries = %+v", entries)
	}
	entries = hardAnalyze("https://app.example.test/x",
		`<script>var password=true; navigator.credentials.get({password, mediation:'optional'})</script>`)
	if len(entries) != 1 || entries[0].Shapes[0] != "credentials.get:password" {
		t.Fatalf("shorthand entries = %+v", entries)
	}
	body := "<script>" +
		"var s = `${navigator.credentials.get({password:true})}`;" +
		`var r = /a\/b/; var q = x / 2;` +
		"navigator.credentials.get({publicKey:{}});" +
		"</script>"
	entries = hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, body := range []string{
		`<script>/* unterminated navigator.credentials.get({password:true})`,
		`<!-- unterminated <script>navigator.credentials.get({password:true})</script>`,
		`<script>navigator.credentials.get({federated:{providers:'https://idp.example.test'}})</script>`,
	} {
		_ = hardAnalyze("https://app.example.test/x", body)
	}
	entries = hardAnalyze("https://app.example.test/x",
		`<button onclick="navigator.credentials.get({password:true})">x</button>`)
	if len(entries) != 1 {
		t.Fatalf("handler entries = %+v", entries)
	}
}

// Escape soup in literals and concurrent Analyze calls:
// the lexer decodes every escape form without inventing
// calls, and shared regex state is race-free.
func TestHardeningEscapeSoupAndConcurrent(t *testing.T) {
	body := `<script>var a='x\ny\tz\rw\bv\fu\0s';` +
		"var b='line\\\ncontinuation';" +
		`var c="\x41Bé"; var d='it\'s';` +
		"navigator.credentials.get({password:true});</script>"
	entries := hardAnalyze("https://app.example.test/x", body)
	if len(entries) != 1 || entries[0].Verdict != VerdictGet {
		t.Fatalf("escape soup entries = %+v", entries)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				_ = hardAnalyze("https://app.example.test/x", body)
			}
		}()
	}
	wg.Wait()
}
