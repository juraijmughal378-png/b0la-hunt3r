package credentialguard

// Hardening wave8: hand-built Entry injection through
// Detail(), empty identity labels inventoried as a
// blank identity, unbounded template paths,
// parenthesised/comma-indirect and .call/.apply
// credential calls, falsy option spellings, getter and
// method-shorthand option keys, a unicode-letter
// lookalike global, and stringifying provider wrappers.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w8Page(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
	})
}

// A hand-built entry cannot inject lines or fake a
// second identity through Detail().
func TestWave8DetailScrub(t *testing.T) {
	e := Entry{
		Template: "/x\nFAKE LINE", Method: "GET\x1b[31m",
		Verdict:    VerdictGet,
		Identities: []string{"alice,bob\nmallory", "  "},
		Hits:       1, Statuses: []int{200},
		Shapes: []string{"credentials.get:password\nFAKE"},
	}
	d := e.Detail()
	if strings.ContainsAny(d, "\n\r\x1b") {
		t.Fatalf("detail carries control junk: %q", d)
	}
	if strings.Contains(d, "alice,bob") {
		t.Fatalf("detail fakes a second identity: %q", d)
	}
}

// An empty/blank identity label is no identity, not a
// blank one in the inventory.
func TestWave8EmptyIdentityNotInventoried(t *testing.T) {
	ex := page("https://app.example.test/login",
		`<script>navigator.credentials.get({password:true})</script>`)
	ex.IdentityLabel = "   "
	entries := Analyze([]models.Exchange{ex})
	if len(entries) != 1 || len(entries[0].Identities) != 0 {
		t.Fatalf("entries = %+v, want no identities", entries)
	}
}

// Template paths are bounded like the sibling guards:
// segment count capped, over-long segment folded.
func TestWave8TemplateBounded(t *testing.T) {
	deep := "https://app.example.test/" + strings.Repeat("seg/", 60) + "login"
	entries := Analyze([]models.Exchange{
		page(deep, `<script>navigator.credentials.get({password:true})</script>`),
	})
	if len(entries) != 1 || len(entries[0].Template) > 160 ||
		!strings.HasSuffix(entries[0].Template, "/{id}") {
		t.Fatalf("deep template unbounded: %+v", entries)
	}
	long := "https://app.example.test/" +
		strings.Repeat("word-", 12) + "end/login"
	entries = Analyze([]models.Exchange{
		page(long, `<script>navigator.credentials.get({password:true})</script>`),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Template, "word-") {
		t.Fatalf("long segment printed verbatim: %+v", entries)
	}
}

// Parenthesised, comma-indirect and .call/.apply
// spellings call the same method; the options are the
// second argument under .call/.apply, and a credential
// constructed there is classified by the call.
func TestWave8IndirectCalls(t *testing.T) {
	for name, body := range map[string]string{
		"paren": `<script>(navigator.credentials.get)({password:true})</script>`,
		"comma": `<script>(0,navigator.credentials.get)({password:true})</script>`,
		"call":  `<script>navigator.credentials.get.call(navigator.credentials,{password:true})</script>`,
		"apply": `<script>navigator.credentials.get.apply(navigator.credentials,[{password:true}])</script>`,
	} {
		entries := w8Page(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictGet ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" {
			t.Fatalf("%s: entries = %+v, want get:password", name, entries)
		}
	}
	entries := w8Page(`<script>navigator.credentials.store.call(navigator.credentials,` +
		`new PasswordCredential({id:"u",password:"p"}))</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictPasswordCredential ||
		entries[0].Hits != 1 {
		t.Fatalf("store.call construct double-counted/missed: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "password:\"p\"") {
		t.Fatalf("detail leaks credential value: %s", entries[0].Detail())
	}
	// A unicode-letter lookalike is not the global.
	if entries := w8Page("<script>αnavigator.credentials.get({password:true})</script>"); len(entries) != 0 {
		t.Fatalf("unicode lookalike inventoried: %+v", entries)
	}
}

// Falsy option spellings request nothing; truthy
// negations still count.
func TestWave8FalsySpellings(t *testing.T) {
	for _, value := range []string{
		"void(0)", "NaN", "0.0", "0x0", "-0", "!!false", "!true", "!1",
	} {
		entries := w8Page(`<script>navigator.credentials.get({password:` +
			value + `})</script>`)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:generic" {
			t.Fatalf("password:%s = %+v, want generic only", value, entries)
		}
	}
	for _, value := range []string{"!0", "!false", "1", "'false'"} {
		entries := w8Page(`<script>navigator.credentials.get({password:` +
			value + `})</script>`)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" {
			t.Fatalf("password:%s = %+v, want password shape", value, entries)
		}
	}
}

// Getter and method-shorthand keys supply the option
// when the API reads it.
func TestWave8GetterAndMethodKeys(t *testing.T) {
	for name, body := range map[string]string{
		"getter":        `<script>navigator.credentials.get({get password(){return true}})</script>`,
		"method":        `<script>navigator.credentials.get({password(){return true}})</script>`,
		"quoted method": `<script>navigator.credentials.get({'password'(){return true}})</script>`,
		"quoted getter": `<script>navigator.credentials.get({get 'password'(){return true}})</script>`,
	} {
		entries := w8Page(body)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" {
			t.Fatalf("%s: entries = %+v, want get:password", name, entries)
		}
	}
}

// Stringifying provider wrappers resolve to the literal
// inside; a same-origin wrapper stays quiet-federated.
func TestWave8ProviderWrappers(t *testing.T) {
	for name, provider := range map[string]string{
		"url object": `new URL("https://idp.other.test")`,
		"toString":   `"https://idp.other.test".toString()`,
		"String()":   `String("https://idp.other.test")`,
	} {
		entries := w8Page(`<script>new FederatedCredential({id:"a",provider:` +
			provider + `})</script>`)
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictFederatedCrossOrigin {
			t.Fatalf("%s: entries = %+v, want cross-origin", name, entries)
		}
		if strings.Contains(entries[0].Detail(), "idp.other.test") {
			t.Fatalf("%s: detail leaks provider host", name)
		}
	}
	// Nested wrappers unwrap; .call with no options
	// argument is a generic get, not a crash or a miss.
	entries := w8Page(`<script>new FederatedCredential({id:"a",` +
		`provider:String(new URL("https://idp.other.test").toString())})</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin {
		t.Fatalf("nested wrappers = %+v, want cross-origin", entries)
	}
	entries = w8Page(`<script>navigator.credentials.get.call(navigator.credentials)</script>`)
	if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "credentials.get:generic" {
		t.Fatalf("get.call without options = %+v, want generic", entries)
	}
	entries = w8Page(`<script>new FederatedCredential({id:"a",` +
		`provider:new URL("https://app.example.test")})</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCredential {
		t.Fatalf("same-origin URL provider = %+v, want federated", entries)
	}
}
