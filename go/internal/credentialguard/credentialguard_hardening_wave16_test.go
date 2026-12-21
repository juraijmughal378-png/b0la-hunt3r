package credentialguard

// Hardening wave16: .bind credential calls missed (or
// their construction counted only as a standalone
// construct), and falsy numeric option spellings
// (0n, 0.00, .0, 0e0, 0b0, 0o0) requesting a kind.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w16Page(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
	})
}

// .bind names the same method: the options are the bound
// second argument if present, else the first argument of
// the call that follows; a construction there is
// classified by the call, not counted twice.
func TestWave16BindCalls(t *testing.T) {
	for name, body := range map[string]string{
		"bind then call": `<script>navigator.credentials.get.bind(navigator.credentials)({password:true})</script>`,
		"bound options":  `<script>navigator.credentials.get.bind(navigator.credentials,{password:true})()</script>`,
		"bound wins":     `<script>navigator.credentials.get.bind(navigator.credentials,{password:true})({publicKey:{}})</script>`,
		"optional bind":  `<script>navigator.credentials.get.bind(navigator.credentials)?.({password:true})</script>`,
	} {
		entries := w16Page(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictGet ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" ||
			entries[0].Hits != 1 {
			t.Fatalf("%s: entries = %+v, want get:password x1", name, entries)
		}
	}
	for name, body := range map[string]string{
		"store bind then call": `<script>navigator.credentials.store.bind(navigator.credentials)(new PasswordCredential({id:"u",password:"p"}))</script>`,
		"store bound cred":     `<script>navigator.credentials.store.bind(navigator.credentials,new PasswordCredential({id:"u",password:"p"}))()</script>`,
	} {
		entries := w16Page(body)
		if len(entries) != 1 ||
			entries[0].Verdict != VerdictPasswordCredential ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.store:password-credential" ||
			entries[0].Hits != 1 {
			t.Fatalf("%s: entries = %+v, want store:password-credential x1", name, entries)
		}
		if strings.Contains(entries[0].Detail(), "password:\"p\"") {
			t.Fatalf("%s: detail leaks credential value", name)
		}
	}
	// A bound get never called in the snippet is still a
	// generic get shape, not a crash or a miss; a
	// lookalike .binder is not .bind.
	entries := w16Page(`<script>const g=navigator.credentials.get.bind(navigator.credentials)</script>`)
	if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "credentials.get:generic" {
		t.Fatalf("uncalled bind = %+v, want generic", entries)
	}
	if entries := w16Page(`<script>navigator.credentials.get.binder(navigator.credentials)({password:true})</script>`); len(entries) != 0 {
		t.Fatalf("binder lookalike inventoried: %+v", entries)
	}
}

// Falsy numeric spellings request nothing; truthy
// numerics still count.
func TestWave16FalsyNumericSpellings(t *testing.T) {
	for _, value := range []string{
		"0n", "0.00", ".0", "0e0", "0b0", "0o0", "(0n)", "!!0n",
	} {
		entries := w16Page(`<script>navigator.credentials.get({password:` +
			value + `})</script>`)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:generic" {
			t.Fatalf("password:%s = %+v, want generic only", value, entries)
		}
	}
	for _, value := range []string{"1n", "0.5", "-1", "1e0"} {
		entries := w16Page(`<script>navigator.credentials.get({password:` +
			value + `})</script>`)
		if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" {
			t.Fatalf("password:%s = %+v, want password shape", value, entries)
		}
	}
}
