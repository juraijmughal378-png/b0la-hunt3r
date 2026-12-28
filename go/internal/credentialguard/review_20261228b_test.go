package credentialguard

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Review 2026-12-28 second pass: container / sequence /
// await / computed-key aliases, options and provider
// values held in simple variables, and encoded or
// destructured string execution. Credential values in
// fixtures are assembled at runtime and must never echo.

func review28bCheck(t *testing.T, name, body, verdict, shape string) {
	t.Helper()
	entries := review28Entries(body)
	if len(entries) != 1 || entries[0].Verdict != verdict ||
		len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != shape {
		t.Errorf("%s: entries = %+v, want %s %s", name, entries, verdict, shape)
	}
}

func TestReview20261228bContainerAndIndirectAliases(t *testing.T) {
	secret := "Zq9W8e7R6" + "t5Y4u3I2o1P0aSdF"
	for name, tc := range map[string]struct {
		body, verdict, shape string
	}{
		"array index": {
			`<script>const a=[navigator.credentials]; a[0].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"object member": {
			`<script>const o={c:navigator.credentials}; o.c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"object assign member": {
			`<script>const o={}; o.c=navigator.credentials; o.c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"sequence alias": {
			`<script>const c=(0,navigator.credentials); c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"await alias": {
			`<script>const c=await navigator.credentials; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"computed destructure": {
			`<script>const {['credentials']:c}=navigator; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"variable member key": {
			`<script>const k="credentials"; navigator[k].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"variable member key atob": {
			`<script>const k=atob("` +
				base64.StdEncoding.EncodeToString([]byte("credentials")) +
				`"); navigator[k].get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"array index ctor": {
			`<script>const a=[PasswordCredential]; ` +
				`navigator.credentials.store(new a[0]({id:"u",password:"` + secret + `"}))</script>`,
			VerdictPasswordCredential, "credentials.store:password-credential"},
	} {
		review28bCheck(t, name, tc.body, tc.verdict, tc.shape)
		entries := review28Entries(tc.body)
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), secret) {
			t.Errorf("%s: detail leaks credential value", name)
		}
	}
	// Positive controls: containers of lookalikes, a
	// reassigned container/member/key, and a variable key
	// naming something else stay quiet.
	for name, body := range map[string]string{
		"lookalike array":    `<script>const a=[foo.credentials]; a[0].get({password:true})</script>`,
		"lookalike object":   `<script>const o={c:foo.credentials}; o.c.get({password:true})</script>`,
		"reassigned array":   `<script>let a=[navigator.credentials]; a=[foo]; a[0].get({password:true})</script>`,
		"reassigned member":  `<script>const o={c:navigator.credentials}; o.c=foo; o.c.get({password:true})</script>`,
		"reassigned key":     `<script>let k="credentials"; k="userAgent"; navigator[k].get({password:true})</script>`,
		"other key":          `<script>const k="userAgent"; navigator[k].toString()</script>`,
		"sequence lookalike": `<script>const c=(0,foo.credentials); c.get({password:true})</script>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}

func TestReview20261228bVariableOptionsAndProvider(t *testing.T) {
	secret := "Zq9W8e7R6" + "t5Y4u3I2o1P0aSdF"
	for name, tc := range map[string]struct {
		body, verdict, shape string
	}{
		"options variable": {
			`<script>const opts={password:true}; navigator.credentials.get(opts)</script>`,
			VerdictGet, "credentials.get:password"},
		"options spread variable": {
			`<script>const opts={password:true}; navigator.credentials.get({...opts})</script>`,
			VerdictGet, "credentials.get:password"},
		"provider variable": {
			`<script>const p="https://idp.other.test"; ` +
				`new FederatedCredential({id:"u",provider:p})</script>`,
			VerdictFederatedCrossOrigin, "construct:federated-cross-origin"},
		"federated options variable": {
			`<script>const opts={federated:{providers:["https://idp.other.test"]}}; ` +
				`navigator.credentials.get(opts)</script>`,
			VerdictFederatedCrossOrigin, "credentials.get:federated-cross-origin"},
		"store ctor variable": {
			`<script>const cred=new PasswordCredential({id:"u",password:"` + secret +
				`"}); navigator.credentials.store(cred)</script>`,
			VerdictPasswordCredential, "credentials.store:password-credential"},
	} {
		review28bCheck(t, name, tc.body, tc.verdict, tc.shape)
		entries := review28Entries(tc.body)
		if len(entries) == 1 && strings.Contains(entries[0].Detail(), secret) {
			t.Errorf("%s: detail leaks credential value", name)
		}
	}
	// Positive controls: a reassigned options variable
	// falls back to generic (still inventoried, not
	// password), a same-origin provider variable stays
	// same-origin, and a dynamic options value is generic.
	entries := review28Entries(
		`<script>let opts={password:true}; opts={}; navigator.credentials.get(opts)</script>`)
	if len(entries) != 1 || len(entries[0].Shapes) != 1 ||
		entries[0].Shapes[0] != "credentials.get:generic" {
		t.Errorf("reassigned opts = %+v, want generic", entries)
	}
	review28bCheck(t, "same-origin provider var",
		`<script>const p="https://app.example.test"; `+
			`new FederatedCredential({id:"u",provider:p})</script>`,
		VerdictFederatedCredential, "construct:federated-credential")
	entries = review28Entries(
		`<script>navigator.credentials.get(buildOpts())</script>`)
	if len(entries) != 1 || entries[0].Shapes[0] != "credentials.get:generic" {
		t.Errorf("dynamic opts = %+v, want generic", entries)
	}
}

func TestReview20261228bEncodedFunctionAndEvalAliases(t *testing.T) {
	inner := "navigator.credentials.get({password:true})"
	encoded := base64.StdEncoding.EncodeToString([]byte(inner))
	for name, body := range map[string]string{
		"new Function atob":  `<script>new Function(atob("` + encoded + `"))()</script>`,
		"Function atob":      `<script>Function(atob("` + encoded + `"))()</script>`,
		"Reflect apply eval": `<script>Reflect.apply(eval,null,["` + inner + `"])</script>`,
		"destructured eval":  `<script>const {eval:e}=window; e("` + inner + `")</script>`,
		"array eval":         `<script>const [e]=[eval]; e("` + inner + `")</script>`,
		"setTimeout bind":    `<script>setTimeout.bind(null,"` + inner + `",0)()</script>`,
	} {
		review28bCheck(t, name, body, VerdictGet, "credentials.get:password")
	}
	// Positive controls: benign encoded Function body, a
	// lookalike destructured eval, and a reassigned
	// destructured alias stay quiet.
	benign := base64.StdEncoding.EncodeToString([]byte("console.log(1)"))
	for name, body := range map[string]string{
		"benign Function atob":   `<script>new Function(atob("` + benign + `"))()</script>`,
		"lookalike destructure":  `<script>const {eval:e}=foo; e("` + inner + `")</script>`,
		"reassigned destructure": `<script>let {eval:e}=window; e=foo; e("` + inner + `")</script>`,
		"plain Function":         `<script>new Function("return 1")()</script>`,
	} {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s control inventoried: %+v", name, entries)
		}
	}
}
