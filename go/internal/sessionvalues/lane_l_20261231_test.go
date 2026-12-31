package sessionvalues

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane L 2026-12-31: session values carried in XML or YAML
// bodies were neither learned nor substituted, so a replay
// of an XML/YAML update kept the stale token and failed for
// a session reason the substitution exists to remove.
func TestLaneL20261231XMLAndYAMLSessionValues(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(
		`<form><csrf_token>xml-new-token</csrf_token>` +
			`<field authenticity_token="xml-attr-token"/></form>`))
	if got := store.ValueOf("csrf_token"); got != "xml-new-token" {
		t.Errorf("XML element value = %q", got)
	}
	if got := store.ValueOf("authenticity_token"); got != "xml-attr-token" {
		t.Errorf("XML attribute value = %q", got)
	}
	store.Observe(getExchange("csrf_token: yaml-new-token\nrole: user\n"))
	if got := store.ValueOf("csrf_token"); got != "yaml-new-token" {
		t.Errorf("YAML value = %q", got)
	}

	out := store.Substitute(models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL:         "http://127.0.0.1/submit",
		RequestBody: `<form><csrf_token>stale-xml</csrf_token><name>alice</name></form>`,
	})
	if !strings.Contains(out.RequestBody, "<csrf_token>yaml-new-token</csrf_token>") ||
		!strings.Contains(out.RequestBody, "<name>alice</name>") {
		t.Errorf("XML substitute = %q", out.RequestBody)
	}
	out = store.Substitute(models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL:         "http://127.0.0.1/submit",
		RequestBody: "csrf_token: stale-yaml\nrole: user\n",
	})
	if out.RequestBody != "csrf_token: yaml-new-token\nrole: user\n" {
		t.Errorf("YAML substitute = %q", out.RequestBody)
	}
	out = store.Substitute(models.Exchange{
		IdentityLabel: "alice", Method: "POST",
		URL:         "http://127.0.0.1/submit",
		RequestBody: `<field authenticity_token="stale-attr" name="alice"/>`,
	})
	if !strings.Contains(out.RequestBody, `authenticity_token="xml-attr-token"`) ||
		!strings.Contains(out.RequestBody, `name="alice"`) {
		t.Errorf("XML attribute substitute = %q", out.RequestBody)
	}
	// Positive controls: JSON and form substitution still work,
	// and a non-session XML field is untouched.
	out = store.Substitute(models.Exchange{
		RequestBody: `{"csrf_token":"stale-json","name":"alice"}`,
	})
	if !strings.Contains(out.RequestBody, "yaml-new-token") {
		t.Errorf("JSON substitute = %q", out.RequestBody)
	}
	out = store.Substitute(models.Exchange{
		RequestBody: `<form><name>alice</name></form>`,
	})
	if out.RequestBody != `<form><name>alice</name></form>` {
		t.Errorf("non-session XML changed: %q", out.RequestBody)
	}
}

// Lane L wave 2: XML comments and script strings are inert
// lookalikes; learning from them plants a fake token, and
// substituting into them leaks the fresh token into a comment.
func TestLaneL20261231XMLCommentAndScriptInert(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(
		`<!-- <csrf_token>comment-token</csrf_token> -->` +
			`<script>var x = "<csrf_token>script-token</csrf_token>";</script>`))
	if store.Has("csrf_token") {
		t.Errorf("learned inert token %q", store.ValueOf("csrf_token"))
	}
	store.Observe(getExchange(`<csrf_token>real-token</csrf_token>`))
	out := store.Substitute(models.Exchange{
		RequestBody: `<!-- <csrf_token>stale</csrf_token> --><csrf_token>stale</csrf_token>`,
	})
	if strings.Contains(out.RequestBody, "<!-- <csrf_token>real-token") {
		t.Errorf("substituted into comment: %q", out.RequestBody)
	}
	if !strings.Contains(out.RequestBody, "--><csrf_token>real-token</csrf_token>") {
		t.Errorf("real element not substituted: %q", out.RequestBody)
	}
}

// Lane L wave 3: XML entity spellings decode on learn, and
// a learned value is escaped for the carrier it is
// substituted into, never injected raw.
func TestLaneL20261231XMLEntityAndSubstituteEscaping(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`<csrf_token>a&amp;b&lt;c</csrf_token>`))
	if got := store.ValueOf("csrf_token"); got != "a&b<c" {
		t.Errorf("entity-decoded value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: `<form><csrf_token>old</csrf_token></form>`,
	})
	if !strings.Contains(out.RequestBody, "<csrf_token>a&amp;b&lt;c</csrf_token>") {
		t.Errorf("XML substitute not escaped: %q", out.RequestBody)
	}
	out = store.Substitute(models.Exchange{
		RequestBody: "csrf_token: old\nrole: user\n",
	})
	if strings.Contains(out.RequestBody, "csrf_token: a&b<c\n") {
		t.Errorf("YAML substitute not quoted/escaped: %q", out.RequestBody)
	}
	if !strings.Contains(out.RequestBody, "a&b<c") {
		t.Errorf("YAML substitute lost value: %q", out.RequestBody)
	}
}

// Lane L wave 4: template and RCDATA content is inert for
// the XML/YAML carrier scan too, as it is for HTML fields.
func TestLaneL20261231TemplateAndTextareaInert(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(
		`<template><csrf_token>template-token</csrf_token></template>` +
			`<textarea><csrf_token>textarea-token</csrf_token></textarea>` +
			`<title><csrf_token>title-token</csrf_token></title>`))
	if store.Has("csrf_token") {
		t.Errorf("learned inert token %q", store.ValueOf("csrf_token"))
	}
	store.Observe(getExchange(`<csrf_token>real-token</csrf_token>`))
	if got := store.ValueOf("csrf_token"); got != "real-token" {
		t.Errorf("real token = %q", got)
	}
}

// Lane L wave 5: bracket-nested form session fields keep
// the stale value under substitution.
func TestLaneL20261231BracketFormSubstitute(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"csrf_token":"fresh-token"}`))
	out := store.Substitute(models.Exchange{
		RequestBody: "user[csrf_token]=stale&name=alice",
	})
	if out.RequestBody != "user[csrf_token]=fresh-token&name=alice" {
		t.Errorf("bracket form substitute = %q", out.RequestBody)
	}
}

// Lane L wave 8: form-encoded response bodies and YAML
// anchored values carry session fields too.
func TestLaneL20261231FormAndYAMLAnchorLearn(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange("csrf_token=form-token&name=alice"))
	if got := store.ValueOf("csrf_token"); got != "form-token" {
		t.Errorf("form value = %q", got)
	}
	store.Observe(getExchange("csrf_token: &anchor yaml-token\nrole: user\n"))
	if got := store.ValueOf("csrf_token"); got != "yaml-token" {
		t.Errorf("YAML anchored value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: "csrf_token: &anchor stale\nrole: user\n",
	})
	if out.RequestBody != "csrf_token: &anchor yaml-token\nrole: user\n" {
		t.Errorf("YAML anchored substitute = %q", out.RequestBody)
	}
}

// Lane L wave 9: YAML flow mapping session field.
func TestLaneL20261231YAMLFlowMapping(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange("{csrf_token: flow-token, role: user}\n"))
	if got := store.ValueOf("csrf_token"); got != "flow-token" {
		t.Errorf("flow value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: "{csrf_token: stale, role: user}\n",
	})
	if out.RequestBody != "{csrf_token: flow-token, role: user}\n" {
		t.Errorf("flow substitute = %q", out.RequestBody)
	}
}

// Lane L wave 13: YAML trailing comment after the value.
func TestLaneL20261231YAMLTrailingComment(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange("csrf_token: fresh-token # rotated\nrole: user\n"))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("commented YAML value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: "csrf_token: stale # old\nrole: user\n",
	})
	if out.RequestBody != "csrf_token: fresh-token # old\nrole: user\n" {
		t.Errorf("commented YAML substitute = %q", out.RequestBody)
	}
}

// Lane L wave 15: JSON name/value session carrier.
func TestLaneL20261231JSONNameValueCarrier(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"name":"csrf_token","value":"fresh-token"}`))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("name/value value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: `{"name":"csrf_token","value":"stale"}`,
	})
	if !strings.Contains(out.RequestBody, "fresh-token") ||
		strings.Contains(out.RequestBody, "stale") {
		t.Errorf("name/value substitute = %q", out.RequestBody)
	}
}

// Lane L wave 16: XML name/value attribute carrier.
func TestLaneL20261231XMLNameValueCarrier(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`<field name="csrf_token" value="fresh-token"/>`))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("XML name/value value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: `<field name="csrf_token" value="stale"/>`,
	})
	if !strings.Contains(out.RequestBody, `value="fresh-token"`) {
		t.Errorf("XML name/value substitute = %q", out.RequestBody)
	}
}

// Lane L wave 18: attribute-value and preformatted
// lookalikes are inert for the XML/YAML scan.
func TestLaneL20261231AttributeAndPreLookalikesInert(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(
		`<input title="<csrf_token>title-token</csrf_token>">` +
			`<div title='csrf_token="attr-token"'></div>` +
			"<pre>csrf_token: pre-token</pre>"))
	if store.Has("csrf_token") {
		t.Errorf("learned lookalike token %q", store.ValueOf("csrf_token"))
	}
	store.Observe(getExchange(`<csrf_token>real-token</csrf_token>`))
	if got := store.ValueOf("csrf_token"); got != "real-token" {
		t.Errorf("real token = %q", got)
	}
}

// Lane L wave 19: name/value split across form pairs.
func TestLaneL20261231FormNameValueSubstitute(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`{"csrf_token":"fresh-token"}`))
	out := store.Substitute(models.Exchange{
		URL:         "http://127.0.0.1/submit?name=csrf_token&value=stale&page=2",
		RequestBody: "name=csrf_token&value=stale&role=user",
	})
	if out.URL != "http://127.0.0.1/submit?name=csrf_token&value=fresh-token&page=2" {
		t.Errorf("URL name/value substitute = %q", out.URL)
	}
	if out.RequestBody != "name=csrf_token&value=fresh-token&role=user" {
		t.Errorf("form name/value substitute = %q", out.RequestBody)
	}
}

// Lane L wave 20: XML entry key session carrier.
func TestLaneL20261231XMLEntryKeyCarrier(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`<entry key="csrf_token">fresh-token</entry>`))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("entry value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: `<entry key="csrf_token">stale</entry>`,
	})
	if out.RequestBody != `<entry key="csrf_token">fresh-token</entry>` {
		t.Errorf("entry substitute = %q", out.RequestBody)
	}
}

// Lane L wave 21: YAML name/value carrier.
func TestLaneL20261231YAMLNameValueCarrier(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange("- name: csrf_token\n  value: fresh-token\n"))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("YAML name/value value = %q", got)
	}
	out := store.Substitute(models.Exchange{
		RequestBody: "- name: csrf_token\n  value: stale\n",
	})
	if out.RequestBody != "- name: csrf_token\n  value: fresh-token\n" {
		t.Errorf("YAML name/value substitute = %q", out.RequestBody)
	}
}

// Lane L wave 27: entry-key CDATA carrier.
func TestLaneL20261231XMLEntryKeyCDATA(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange(`<entry key="csrf_token"><![CDATA[fresh-token]]></entry>`))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("entry CDATA value = %q", got)
	}
}

// Lane L wave 31: form name/value learn.
func TestLaneL20261231FormNameValueLearn(t *testing.T) {
	store := NewSessionValueStore()
	store.Observe(getExchange("name=csrf_token&value=fresh-token&role=user"))
	if got := store.ValueOf("csrf_token"); got != "fresh-token" {
		t.Errorf("form name/value value = %q", got)
	}
}
