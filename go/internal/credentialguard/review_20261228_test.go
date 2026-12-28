package credentialguard

import (
	"encoding/base64"
	"strconv"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: indirect / encoded string execution,
// computed-member spellings that resolve to the credential
// API names, and alias chains / assignment aliases /
// nested destructures. Credential values in fixtures are
// assembled at runtime and must never echo in Detail.

func review28Entries(body string) []Entry {
	return Analyze([]models.Exchange{
		page("https://app.example.test/login", body),
	})
}

func TestReview20261228IndirectAndEncodedStringEval(t *testing.T) {
	inner := "navigator.credentials.get({password:true})"
	encoded := base64.StdEncoding.EncodeToString([]byte(inner))
	codes := make([]string, 0, len(inner))
	for _, r := range inner {
		codes = append(codes, strconv.Itoa(int(r)))
	}
	for name, body := range map[string]string{
		"function no new":   `<script>Function("return ` + inner + `")()</script>`,
		"eval call":         `<script>eval.call(null, "` + inner + `")</script>`,
		"eval apply":        `<script>eval.apply(null, ["` + inner + `"])</script>`,
		"setTimeout call":   `<script>setTimeout.call(null, "` + inner + `", 0)</script>`,
		"eval alias":        `<script>const e = eval; e("` + inner + `")</script>`,
		"window eval alias": `<script>const e = window.eval; e("` + inner + `")</script>`,
		"eval atob":         `<script>eval(atob("` + encoded + `"))</script>`,
		"eval char codes":   `<script>eval(String.fromCharCode(` + strings.Join(codes, ",") + `))</script>`,
		"import data":       `<script>import("data:text/javascript,` + inner + `")</script>`,
		"import data b64":   `<script>import("data:text/javascript;base64,` + encoded + `")</script>`,
		"document write":    `<script>document.write("<script>` + inner + `<\/script>")</script>`,
	} {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictGet ||
			len(entries[0].Shapes) != 1 ||
			entries[0].Shapes[0] != "credentials.get:password" {
			t.Errorf("%s: entries = %+v, want get:password", name, entries)
		}
	}
	// Positive controls: lookalike eval, a reassigned eval
	// alias, inert innerHTML script text, a remote import
	// whose code is not in the body, and benign encoded
	// code all stay quiet.
	benign := base64.StdEncoding.EncodeToString([]byte("console.log(1)"))
	for name, body := range map[string]string{
		"lookalike eval":  `<script>foo.eval("` + inner + `")</script>`,
		"reassigned":      `<script>let e = eval; e = foo; e("` + inner + `")</script>`,
		"innerHTML inert": `<script>el.innerHTML = "<script>` + inner + `<\/script>"</script>`,
		"remote import":   `<script>import("https://cdn.example.test/x.js")</script>`,
		"benign atob":     `<script>eval(atob("` + benign + `"))</script>`,
		"plain string":    `<script>var s = "` + inner + `";</script>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228ComputedMemberSpellings(t *testing.T) {
	cred := base64.StdEncoding.EncodeToString([]byte("credentials"))
	nav := base64.StdEncoding.EncodeToString([]byte("navigator"))
	ctor := base64.StdEncoding.EncodeToString([]byte("Password" + "Credential"))
	secret := "Zq9W8e7R6" + "t5Y4u3I2o1P0aSdF"
	for name, tc := range map[string]struct {
		body, verdict, shape string
	}{
		"template interp": {
			"<script>navigator[`cred${\"entials\"}`].get({password:true})</script>",
			VerdictGet, "credentials.get:password"},
		"atob member": {
			`<script>navigator[atob("` + cred + `")].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"atob global": {
			`<script>window[atob("` + nav + `")].credentials.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"char codes member": {
			`<script>navigator[String.fromCharCode(99,114,101,100,101,110,116,105,97,108,115)].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"concat member": {
			`<script>navigator["cred".concat("entials")].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"decodeURIComponent": {
			`<script>navigator[decodeURIComponent("%63redentials")].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"atob constructor": {
			`<script>navigator.credentials.store(new window[atob("` + ctor +
				`")]({id:"u",password:"` + secret + `"}))</script>`,
			VerdictPasswordCredential, "credentials.store:password-credential"},
	} {
		entries := review28Entries(tc.body)
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Errorf("%s: entries = %+v, want %s %s", name, entries, tc.verdict, tc.shape)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), secret) {
			t.Errorf("%s: detail leaks credential value: %s", name, entries[0].Detail())
		}
	}
	// Positive controls: a computed lookalike name and the
	// same computed member on a non-global object.
	lookalike := base64.StdEncoding.EncodeToString([]byte("credentialz"))
	for name, body := range map[string]string{
		"lookalike name": `<script>navigator[atob("` + lookalike + `")].get({password:true})</script>`,
		"non-global":     `<script>foo[atob("` + cred + `")].get({password:true})</script>`,
		"benign member":  `<script>navigator["userAgent"].toString()</script>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228AliasChainsAndNestedDestructure(t *testing.T) {
	secret := "Zq9W8e7R6" + "t5Y4u3I2o1P0aSdF"
	for name, tc := range map[string]struct {
		body, verdict, shape string
	}{
		"assignment alias": {
			`<script>let c; c = navigator.credentials; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"alias chain": {
			`<script>const c = navigator.credentials; const d = c; d.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"method alias chain": {
			`<script>const g = navigator.credentials.get; const h = g; h({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"nested destructure": {
			`<script>const {navigator: {credentials: c}} = window; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"destructure default": {
			`<script>const {credentials: c = {}} = navigator; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"array destructure": {
			`<script>const [c] = [navigator.credentials]; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"ctor alias chain": {
			`<script>const PC = PasswordCredential; const Q = PC; ` +
				`navigator.credentials.store(new Q({id:"u",password:"` + secret + `"}))</script>`,
			VerdictPasswordCredential, "credentials.store:password-credential"},
	} {
		entries := review28Entries(tc.body)
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Errorf("%s: entries = %+v, want %s %s", name, entries, tc.verdict, tc.shape)
		}
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), secret) {
			t.Errorf("%s: detail leaks credential value: %s", name, entries[0].Detail())
		}
	}
	// Positive controls: reassigned chain alias, chain from
	// a lookalike object, and assignment from a lookalike.
	for name, body := range map[string]string{
		"reassigned chain": `<script>const c = navigator.credentials; let d = c; d = foo; d.get({password:true})</script>`,
		"lookalike chain":  `<script>const c = foo.credentials; const d = c; d.get({password:true})</script>`,
		"lookalike assign": `<script>let c; c = foo.credentials; c.get({password:true})</script>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}
