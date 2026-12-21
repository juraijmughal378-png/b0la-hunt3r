package webauthnguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 42 reviewer second pass: executable surfaces the
// lexer missed (script-element handlers, javascript:
// URLs, iframe srcdoc) and one it invented (handlers on
// closing tags, CDATA-quoted script).
func TestWave42ExecutableSurfaces(t *testing.T) {
	counts := map[string]string{
		"script onerror":  `<script src="x.js" onerror="navigator.credentials.create()"></script>`,
		"script onclick":  `<script type="text/plain" onclick="navigator.credentials.create()">x</script>`,
		"js href":         `<a href="javascript:navigator.credentials.create()">x</a>`,
		"js href scheme":  `<a href="  JaVaScRiPt:navigator.credentials.create()">x</a>`,
		"js form action":  `<form action="javascript:navigator.credentials.create()"><input type=submit></form>`,
		"js formaction":   `<form><button formaction="javascript:navigator.credentials.create()">x</button></form>`,
		"srcdoc":          `<iframe srcdoc="<script>navigator.credentials.create()<\/script>"></iframe>`,
		"srcdoc handler":  `<iframe srcdoc="<div onclick='navigator.credentials.create()'></div>"></iframe>`,
		"srcdoc sandbox":  `<iframe sandbox="allow-scripts" srcdoc="<script>navigator.credentials.create()<\/script>"></iframe>`,
		"after cdata":     `<svg><![CDATA[x]]></svg><script>navigator.credentials.create()</script>`,
		"handler control": `<div onclick="navigator.credentials.create()"></div>`,
	}
	for name, body := range counts {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictCreate {
			t.Errorf("%s: got %+v, want one create", name, got)
		}
	}
	inert := map[string]string{
		"closing handler":  `<div></div onclick="navigator.credentials.create()">`,
		"closing script":   `<script>1</script onclick="navigator.credentials.create()">`,
		"js href div":      `<div href="javascript:navigator.credentials.create()">x</div>`,
		"js img src":       `<img src="javascript:navigator.credentials.create()">`,
		"srcdoc sandboxed": `<iframe sandbox srcdoc="<script>navigator.credentials.create()<\/script>"></iframe>`,
		"srcdoc no script": `<iframe sandbox="allow-same-origin" srcdoc="<script>navigator.credentials.create()<\/script>"></iframe>`,
		"cdata svg":        `<svg><![CDATA[<script>navigator.credentials.create()</script>]]></svg>`,
		"template js href": `<template><a href="javascript:navigator.credentials.create()">x</a></template>`,
	}
	for name, body := range inert {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s: got %+v, want inert", name, got)
		}
	}
}

// Navigator and PublicKeyCredential aliases track like
// credentials aliases already did, including copies,
// destructures from the global object, credentials taken
// from a tracked navigator, and rebinding invalidation.
func TestWave42NavAndPKCAliases(t *testing.T) {
	counts := map[string]struct{ body, verdict string }{
		"nav alias":        {`<script>const nav=navigator; nav.credentials.create()</script>`, VerdictCreate},
		"nav alias window": {`<script>const nav=window.navigator; nav.credentials.create()</script>`, VerdictCreate},
		"nav destructure":  {`<script>const {navigator:nav}=window; nav.credentials.create()</script>`, VerdictCreate},
		"nav copy":         {`<script>const nav=navigator; const n2=nav; n2.credentials.create()</script>`, VerdictCreate},
		"cred from nav":    {`<script>const nav=navigator; const c=nav.credentials; c.create()</script>`, VerdictCreate},
		"cred destr nav":   {`<script>const nav=navigator; const {credentials:c}=nav; c.create()</script>`, VerdictCreate},
		"cred destr nav2":  {`<script>const nav=navigator; const {credentials}=nav; credentials.create()</script>`, VerdictCreate},
		"pkc alias":        {`<script>const P=PublicKeyCredential; P.getClientCapabilities()</script>`, VerdictGetClientCapabilities},
		"pkc alias window": {`<script>const P=window.PublicKeyCredential; P.isConditionalMediationAvailable()</script>`, VerdictPublicKeyCredential},
		"pkc destructure":  {`<script>const {PublicKeyCredential:P}=globalThis; P.getClientCapabilities()</script>`, VerdictGetClientCapabilities},
		"pkc copy":         {`<script>const P=PublicKeyCredential; const Q=P; Q.getClientCapabilities()</script>`, VerdictGetClientCapabilities},
		"nav logical keep": {`<script>let nav=navigator; nav||={}; nav.credentials.create()</script>`, VerdictCreate},
		"nav later assign": {`<script>let nav; nav=navigator; nav.credentials.create()</script>`, VerdictCreate},
		"multi declarator": {`<script>const nav=navigator, c=nav.credentials; c.create()</script>`, VerdictCreate},
		"pkc later assign": {`<script>let P; P=PublicKeyCredential; P.getClientCapabilities()</script>`, VerdictGetClientCapabilities},
	}
	for name, c := range counts {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", c.body)})
		if len(got) != 1 || got[0].Verdict != c.verdict {
			t.Errorf("%s: got %+v, want one %s", name, got, c.verdict)
		}
	}
	inert := map[string]string{
		"nav rebind":      `<script>let nav=navigator; nav={}; nav.credentials.create()</script>`,
		"nav compound":    `<script>let nav=navigator; nav+=nav; nav.credentials.create()</script>`,
		"nav untracked":   `<script>const nav=fake; nav.credentials.create()</script>`,
		"cred from fake":  `<script>const nav=fake; const c=nav.credentials; c.create()</script>`,
		"cred destr fake": `<script>const nav=fake; const {credentials:c}=nav; c.create()</script>`,
		"pkc rebind":      `<script>let P=PublicKeyCredential; P={}; P.getClientCapabilities()</script>`,
		"pkc untracked":   `<script>const P=fake; P.getClientCapabilities()</script>`,
		"nav shadowed":    `<script>const navigator=fake; const nav=navigator; nav.credentials.create()</script>`,
		"pkc shadowed":    `<script>const PublicKeyCredential=fake; const P=PublicKeyCredential; P.getClientCapabilities()</script>`,
		"cross category":  `<script>const nav=navigator; nav.create()</script>`,
		"pkc as cred":     `<script>const P=PublicKeyCredential; P.create()</script>`,
	}
	for name, body := range inert {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s: got %+v, want inert", name, got)
		}
	}
	// Qualified source still tracks under a shadowed bare name.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		`<script>const navigator=fake; const nav=window.navigator; nav.credentials.create()</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictCreate {
		t.Errorf("qualified under shadow: %+v", got)
	}
}

// Destructured catch bindings shadow; invisible format
// characters do not split a method or an identity.
func TestWave42CatchShadowAndFormatChars(t *testing.T) {
	inert := map[string]string{
		"catch destr":     `<script>try{}catch({navigator}){navigator.credentials.create()}</script>`,
		"catch destr ren": `<script>try{}catch({x:navigator}){navigator.credentials.create()}</script>`,
		"catch array":     `<script>try{}catch([PublicKeyCredential]){PublicKeyCredential.getClientCapabilities()}</script>`,
	}
	for name, body := range inert {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("%s: got %+v, want inert", name, got)
		}
	}
	// catch ({navigator: x}) binds x, not navigator.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		`<script>try{}catch({navigator:x}){} navigator.credentials.create()</script>`)})
	if len(got) != 1 {
		t.Errorf("catch property name shadowed global: %+v", got)
	}
	a := ex("https://app.example.test/x", `<script>navigator.credentials.create()</script>`)
	b := a
	a.Method, a.IdentityLabel = "G\u200bET", "al\u202eice"
	b.Method, b.IdentityLabel = "GET", "alice"
	got = Analyze([]models.Exchange{a, b})
	if len(got) != 1 || got[0].Method != "GET" || got[0].Hits != 2 ||
		len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Errorf("format chars split aggregation: %+v", got)
	}
}
