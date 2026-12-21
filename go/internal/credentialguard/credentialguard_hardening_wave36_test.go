package credentialguard

// Hardening wave36 (reviewer second pass): Reflect
// spellings, same-snippet aliases/destructures,
// spread-override and Object.assign options, a
// key-shaped path segment / identity / hand-built
// field leaking through the template or Detail, and
// a punycode-vs-unicode provider reading cross-origin.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w36Page(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
	})
}

func TestWave36ReflectSpellings(t *testing.T) {
	for name, body := range map[string]string{
		"apply get":   `<script>Reflect.apply(navigator.credentials.get,navigator.credentials,[{password:true}])</script>`,
		"get method":  `<script>Reflect.get(navigator.credentials,'get').call(navigator.credentials,{password:true})</script>`,
		"get concat":  `<script>Reflect.get(navigator.credentials,'g'+'et')({password:true})</script>`,
		"get creds":   `<script>Reflect.get(navigator,'credentials').get({password:true})</script>`,
		"apply store": `<script>Reflect.apply(navigator.credentials.store,navigator.credentials,[new PasswordCredential({id:"u",password:"p"})])</script>`,
	} {
		entries := w36Page(body)
		want := VerdictGet
		if strings.Contains(name, "store") {
			want = VerdictPasswordCredential
		}
		if len(entries) != 1 || entries[0].Verdict != want || entries[0].Hits != 1 {
			t.Fatalf("%s: entries = %+v, want %s x1", name, entries, want)
		}
		if strings.Contains(entries[0].Detail(), `password:"p"`) {
			t.Fatalf("%s: detail leaks credential value", name)
		}
	}
	entries := w36Page(`<script>Reflect.construct(PasswordCredential,[{id:"u",password:"p"}])</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictPasswordCredential ||
		entries[0].Shapes[0] != "construct:password-credential" {
		t.Fatalf("reflect construct = %+v, want password construct", entries)
	}
	entries = w36Page(`<script>navigator.credentials.store(Reflect.construct(FederatedCredential,[{id:"a",provider:"https://idp.other.test"}]))</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin ||
		entries[0].Hits != 1 {
		t.Fatalf("store reflect construct = %+v, want cross-origin x1", entries)
	}
	// A Reflect.get naming something else is not the API.
	if entries := w36Page(`<script>Reflect.get(navigator.credentials,'preventSilentAccess')()</script>`); len(entries) != 0 {
		t.Fatalf("reflect other method inventoried: %+v", entries)
	}
}

func TestWave36AliasesAndDestructures(t *testing.T) {
	for name, body := range map[string]string{
		"cred alias":     `<script>const c=navigator.credentials;c.get({password:true})</script>`,
		"destructure":    `<script>const {credentials}=navigator;credentials.get({password:true})</script>`,
		"destructure as": `<script>const {credentials:c}=navigator;c.store(new PasswordCredential({id:"u",password:"p"}))</script>`,
		"method alias":   `<script>const g=navigator.credentials.get;g.call(navigator.credentials,{password:true})</script>`,
		"method destr":   `<script>const {get,store}=navigator.credentials;get({password:true})</script>`,
		"ctor alias":     `<script>const PC=PasswordCredential;new PC({id:"u",password:"p"})</script>`,
		"ctor destr":     `<script>const {PasswordCredential:PC}=window;navigator.credentials.store(new PC({id:"u",password:"p"}))</script>`,
	} {
		entries := w36Page(body)
		if len(entries) != 1 || entries[0].Hits != 1 {
			t.Fatalf("%s: entries = %+v, want one hit", name, entries)
		}
		if strings.Contains(entries[0].Detail(), `password:"p"`) {
			t.Fatalf("%s: detail leaks credential value", name)
		}
	}
	for name, body := range map[string]string{
		"reassigned":   `<script>let c=navigator.credentials;c=other;c.get({password:true})</script>`,
		"other object": `<script>const c=other.credentials;c.get({password:true})</script>`,
		"method chain": `<script>const c=navigator.credentials.get;c.get({password:true})</script>`,
		"ctor member":  `<script>const PC=PasswordCredential.foo;new PC({id:"u",password:"p"})</script>`,
	} {
		if entries := w36Page(body); len(entries) != 0 {
			t.Fatalf("%s inventoried: %+v", name, entries)
		}
	}
	// Reassignment after the use does not erase the use.
	entries := w36Page(`<script>let c=navigator.credentials;c.get({password:true});c=other</script>`)
	if len(entries) != 1 {
		t.Fatalf("use before reassignment lost: %+v", entries)
	}
}

func TestWave36SpreadAndObjectAssignOptions(t *testing.T) {
	entries := w36Page(`<script>navigator.credentials.get({password:true,...{password:false}})</script>`)
	if len(entries) != 1 || entries[0].Shapes[0] != "credentials.get:generic" {
		t.Fatalf("spread override = %+v, want generic only", entries)
	}
	entries = w36Page(`<script>navigator.credentials.get({...{password:false},password:true})</script>`)
	if len(entries) != 1 || entries[0].Shapes[0] != "credentials.get:password" {
		t.Fatalf("spread first = %+v, want password", entries)
	}
	entries = w36Page(`<script>navigator.credentials.get(Object.assign({},{password:true}))</script>`)
	if len(entries) != 1 || entries[0].Shapes[0] != "credentials.get:password" {
		t.Fatalf("Object.assign options = %+v, want password", entries)
	}
	entries = w36Page(`<script>new FederatedCredential(Object.assign({},{id:"a",provider:"https://idp.other.test"}))</script>`)
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin {
		t.Fatalf("Object.assign provider = %+v, want cross-origin", entries)
	}
}

func TestWave36KeyShapeNeverPrints(t *testing.T) {
	aws := "AKIA" + strings.Repeat("M", 16)
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/"+aws+"/login",
			`<script>navigator.credentials.get({password:true})</script>`),
	})
	if len(entries) != 1 || strings.Contains(entries[0].Template, aws) ||
		strings.Contains(entries[0].Detail(), aws) ||
		!strings.Contains(entries[0].Template, "{redacted}") {
		t.Fatalf("key segment printed: %+v", entries)
	}
	ex := page("https://app.example.test/login",
		`<script>navigator.credentials.get({password:true})</script>`)
	ex.IdentityLabel = aws
	entries = Analyze([]models.Exchange{ex})
	if len(entries) != 1 || len(entries[0].Identities) != 0 ||
		strings.Contains(entries[0].Detail(), aws) {
		t.Fatalf("key identity printed: %+v", entries)
	}
	hand := Entry{Template: "/" + aws, Method: aws, Verdict: VerdictGet,
		Identities: []string{aws}, Hits: 1, Statuses: []int{200},
		Shapes: []string{aws, "credentials.get:password"}}
	if d := hand.Detail(); strings.Contains(d, aws) ||
		!strings.Contains(d, "credentials.get:password") {
		t.Fatalf("hand-built detail leaks: %q", d)
	}
}

// xn--mnchen-3ya is münchen: same origin, not a
// cross-origin provider. A genuinely different
// punycode host still reads cross-origin.
func TestWave36PunycodeProviderSameOrigin(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://xn--mnchen-3ya.example.test/login",
			`<script>new FederatedCredential({id:"a",provider:"https://münchen.example.test"})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCredential {
		t.Fatalf("punycode same-origin = %+v, want federated", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/login",
			`<script>new FederatedCredential({id:"a",provider:"https://xn--mnchen-3ya.example.test"})</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictFederatedCrossOrigin {
		t.Fatalf("punycode cross-origin = %+v, want cross-origin", entries)
	}
}
