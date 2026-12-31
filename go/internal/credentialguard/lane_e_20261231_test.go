package credentialguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane E (2026-12-31): alias / Reflect / string-eval /
// duplicate-key / host-folding / secret-label shapes.
func laneECred(body string) []Entry {
	return Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: "https://app.example.test/login", ResponseBody: body}})
}

func TestLaneETaggedStringEval(t *testing.T) {
	for _, body := range []string{
		"<script>eval`navigator.credentials.get({password:true})`</script>",
		"<script>Function`return navigator.credentials.get({password:true})`()</script>",
		"<script>setTimeout`navigator.credentials.get({password:true})`</script>",
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("tagged string-eval missed: %s -> %+v", body, got)
		}
	}
	if got := laneECred(`<script>eval("navigator.credentials.get({password:true})")</script>`); len(got) != 1 {
		t.Fatalf("positive control missed: %+v", got)
	}
	for _, body := range []string{
		"<script>const eval = s => s; eval`navigator.credentials.get({password:true})`</script>",
		"<script>foo.eval`navigator.credentials.get({password:true})`</script>",
	} {
		if got := laneECred(body); len(got) != 0 {
			t.Errorf("shadowed/member tagged callee counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEContainerAndParenAliases(t *testing.T) {
	for _, body := range []string{
		`<script>(navigator.credentials).get({password:true})</script>`,
		`<script>const a=[navigator.credentials]; a[0].get({password:true})</script>`,
		`<script>const o={}; Object.assign(o,{c:navigator.credentials}); o.c.get({password:true})</script>`,
		`<script>Object.assign({},{c:navigator.credentials}).c.get({password:true})</script>`,
		`<script>const a=[PasswordCredential]; new a[0]({id:"u"})</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("container/paren alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const a=[navigator.credentials]; a[0]={get(){}}; a[0].get({password:true})</script>`,
		`<script>const o={}; Object.assign(o,{c:navigator.credentials}); o.c={get(){}}; o.c.get({password:true})</script>`,
		`<script>const o={}; Object.assign(o,{c:navigator.credentials,c:{get(){}}}); o.c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 0 {
			t.Errorf("mutated/fake container alias counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEShadowedGlobals(t *testing.T) {
	for _, body := range []string{
		`<script>const navigator={credentials:{get(){}}}; navigator.credentials.get({password:true})</script>`,
		`<script>function f(navigator){navigator.credentials.get({password:true})}</script>`,
		`<script>const window={navigator:{credentials:{get(){}}}}; window.navigator.credentials.get({password:true})</script>`,
		`<script>const PasswordCredential=class{}; new PasswordCredential({id:"u"})</script>`,
		`<script>const navigator={credentials:{get(){}}}; const c=navigator.credentials; c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 0 {
			t.Errorf("shadowed global counted: %s -> %+v", body, got)
		}
	}
	// Positive controls: aliases of the real globals count.
	for _, body := range []string{
		`<script>const navigator=window.navigator; navigator.credentials.get({password:true})</script>`,
		`<script>const PasswordCredential=window.PasswordCredential; new PasswordCredential({id:"u"})</script>`,
		`<script>navigator.credentials.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("real global/alias missed: %s -> %+v", body, got)
		}
	}
}

func TestLaneEDuplicateKeysAndHostFolding(t *testing.T) {
	// Duplicate option keys: last wins, as in the browser.
	got := laneECred(`<script>navigator.credentials.get({password:false,password:true})</script>`)
	if len(got) != 1 || len(got[0].Shapes) != 1 || got[0].Shapes[0] != "credentials.get:password" {
		t.Errorf("duplicate key last-true: %+v", got)
	}
	got = laneECred(`<script>navigator.credentials.get({password:true,password:false})</script>`)
	if len(got) != 1 || len(got[0].Shapes) != 1 || got[0].Shapes[0] == "credentials.get:password" {
		t.Errorf("duplicate key last-false still password shape: %+v", got)
	}
	// Host folding: same-origin provider spellings stay quiet
	// federated, a cross-origin duplicate-last provider is
	// the cross-origin verdict.
	got = laneECred(`<script>navigator.credentials.get({federated:{providers:["https://APP.EXAMPLE.TEST."]}})</script>`)
	if len(got) != 1 || got[0].Verdict == VerdictFederatedCrossOrigin {
		t.Errorf("folded same-origin provider: %+v", got)
	}
	got = laneECred(`<script>navigator.credentials.get({federated:{providers:["https://app.example.test"]},federated:{providers:["https://idp.example.test"]}})</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictFederatedCrossOrigin {
		t.Errorf("duplicate federated last cross-origin: %+v", got)
	}
}

func TestLaneESecretLabels(t *testing.T) {
	for _, label := range []string{
		"password=zzzqqq111", "password = zzzqqq111",
		`password="zzzqqq111"`, "passwd=zzzqqq111", "pwd=zzzqqq111",
		"Bearer zzzqqq111", "Authorization: Bearer zzzqqq111",
		"client_secret=zzzqqq111", "refresh_token=zzzqqq111",
		"session=zzzqqq111", "cookie=zzzqqq111", "api_key=zzzqqq111",
		"token: zzzqqq111", "secret=zzzqqq111", "otp=zzzqqq111",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: label, Method: "GET",
			Status: 200, URL: "https://app.example.test/login",
			ResponseBody: `<script>navigator.credentials.get({password:true})</script>`}})
		if len(got) != 1 {
			t.Fatalf("label %q: %+v", label, got)
		}
		joined := strings.Join(got[0].Identities, ",") + got[0].Detail()
		if strings.Contains(joined, "zzzqqq111") {
			t.Errorf("secret label value leaked for %q", label)
		}
	}
	got := laneECred(`<script>navigator.credentials.get({password:true})</script>`)
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("plain identity lost: %+v", got)
	}
}

func TestLaneEContainerAliasesWave2(t *testing.T) {
	for _, body := range []string{
		`<script>const o={}; Reflect.set(o,"c",navigator.credentials); o.c.get({password:true})</script>`,
		`<script>const o={}; Object.defineProperty(o,"c",{value:navigator.credentials}); o.c.get({password:true})</script>`,
		`<script>const m=new Map([["c",navigator.credentials]]); m.get("c").get({password:true})</script>`,
		`<script>const o={...{c:navigator.credentials}}; o.c.get({password:true})</script>`,
		`<script>const a=[navigator.credentials]; a.at(0).get({password:true})</script>`,
		`<script>for(const c of [navigator.credentials]) c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("wave2 container alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const o={}; Reflect.set(o,"c",navigator.credentials); o.c={get(){}}; o.c.get({password:true})</script>`,
		`<script>const m=new Map([["c",navigator.credentials]]); m.set("c",{get(){}}); m.get("c").get({password:true})</script>`,
		`<script>const navigator={credentials:{get(){}}}; const o={}; Reflect.set(o,"c",navigator.credentials); o.c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 0 {
			t.Errorf("wave2 fake/mutated alias counted: %s -> %+v", body, got)
		}
	}
}

func TestLaneEContainerAliasesWave3(t *testing.T) {
	for _, body := range []string{
		`<script>for(const c of [{get(){}},navigator.credentials]) c.get({password:true})</script>`,
		`<script>try{throw navigator.credentials}catch(c){c.get({password:true})}</script>`,
		`<script>for(const c of Object.values({x:navigator.credentials})) c.get({password:true})</script>`,
		`<script>const o={c:navigator.credentials}; Reflect.get(o,"c").get({password:true})</script>`,
		`<script>const o={c:navigator.credentials}; o.c.get({password:true})</script>`,
		`<script>const o={}; Object.assign(o,{x:1},{c:navigator.credentials}); o.c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("wave3 container alias missed: %s -> %+v", body, got)
		}
	}
	for _, body := range []string{
		// Direct eval inherits the outer shadow.
		`<script>const navigator={credentials:{get(){}}}; eval("navigator.credentials.get({password:true})")</script>`,
		`<script>const o={c:navigator.credentials}; o.c={get(){}}; o.c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 0 {
			t.Errorf("wave3 fake/mutated alias counted: %s -> %+v", body, got)
		}
	}
	// Positive control: a timer string runs in global
	// scope, so the outer shadow does not apply.
	if got := laneECred(`<script>const navigator={credentials:{get(){}}}; setTimeout("navigator.credentials.get({password:true})",0)</script>`); len(got) != 1 {
		t.Errorf("timer string-eval should use global navigator: %+v", got)
	}
}

func TestLaneEContainerAliasesWave4(t *testing.T) {
	for _, body := range []string{
		`<script>Promise.resolve(navigator.credentials).then(c=>c.get({password:true}))</script>`,
		`<script>async function f(){const c=await Promise.resolve(navigator.credentials); c.get({password:true})}</script>`,
		`<script>const o=Object.fromEntries([["c",navigator.credentials]]); o.c.get({password:true})</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("wave4 container alias missed: %s -> %+v", body, got)
		}
	}
	if got := laneECred(`<script>const o={}; Object.assign(o,{c:navigator.credentials}); Object.assign(o,{c:{get(){}}}); o.c.get({password:true})</script>`); len(got) != 0 {
		t.Errorf("sequential assign fake-last counted: %+v", got)
	}
}

func TestLaneEWeakRefAlias(t *testing.T) {
	if got := laneECred(`<script>const r=new WeakRef(navigator.credentials); r.deref().get({password:true})</script>`); len(got) != 1 {
		t.Errorf("WeakRef alias missed: %+v", got)
	}
}

func TestLaneEGeneratorAlias(t *testing.T) {
	if got := laneECred(`<script>function* g(){yield navigator.credentials} g().next().value.get({password:true})</script>`); len(got) != 1 {
		t.Errorf("generator alias missed: %+v", got)
	}
}

func TestLaneEFunctionParam(t *testing.T) {
	for _, body := range []string{
		`<script>Function("c","return c.get({password:true})")(navigator.credentials)</script>`,
		`<script>new Function("c","return c.get({password:true})")(navigator.credentials)</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("function-param missed: %s -> %+v", body, got)
		}
	}
	if got := laneECred(`<script>Function("c","return c.get({password:true})")({get(){}})</script>`); len(got) != 0 {
		t.Errorf("function-param fake counted: %+v", got)
	}
}

func TestLaneEContainerAliasesWave7(t *testing.T) {
	for _, body := range []string{
		`<script>const m=new Map([["c",{get(){}}],["c",navigator.credentials]]); m.get("c").get({password:true})</script>`,
		`<script>Promise.resolve(navigator.credentials).then(function(c){c.get({password:true})})</script>`,
	} {
		if got := laneECred(body); len(got) != 1 {
			t.Errorf("wave7 alias missed: %s -> %+v", body, got)
		}
	}
	if got := laneECred(`<script>const m=new Map([["c",navigator.credentials],["c",{get(){}}]]); m.get("c").get({password:true})</script>`); len(got) != 0 {
		t.Errorf("map duplicate fake-last counted: %+v", got)
	}
}

func TestLaneEBraceHeavyBody(t *testing.T) {
	body := "<script>"
	for i := 0; i < 400; i++ {
		body += "const o={a:{b:{c:1}}};Object.assign(o,{x:{y:{z:2}}});"
	}
	body += "navigator.credentials.get({password:true})</script>"
	if got := laneECred(body); len(got) != 1 {
		t.Fatalf("brace-heavy body: %+v", got)
	}
}
