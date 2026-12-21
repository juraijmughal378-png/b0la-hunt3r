package contactsguard

import "testing"

// Wave44 reviewer second pass: template-interpolated
// member names, parenthesised receivers/feature checks,
// .call/.apply/.bind indirection and snippet-local
// aliases are the same Contact Picker shapes.
func TestWave44TemplateParenCallForms(t *testing.T) {
	selects := []string{
		"navigator[`con${'tacts'}`].select(['email'])",
		"(navigator.contacts).select(['email'])",
		"((window.navigator).contacts).select(['email'])",
		"(navigator.contacts.select)(['email'])",
		"('contacts') in navigator",
		"'contacts' in (navigator)",
		"`con${'tacts'}` in navigator",
		"'select' in (navigator.contacts)",
		"navigator.contacts.select.call(navigator.contacts, ['email'])",
		"navigator.contacts.select.apply(navigator.contacts, [['email']])",
		"navigator.contacts.select.bind(navigator.contacts)(['email'])",
	}
	for _, code := range selects {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictSelect] != 1 || len(got) != 1 {
			t.Errorf("select %q: %v", code, got)
		}
	}
	props := []string{
		"((navigator).contacts).getProperties()",
		"navigator.contacts.getProperties.call(navigator.contacts)",
		"'getProperties' in (navigator.contacts)",
	}
	for _, code := range props {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictProperties] != 1 || len(got) != 1 {
			t.Errorf("properties %q: %v", code, got)
		}
	}
}

func TestWave44Aliases(t *testing.T) {
	selects := []string{
		"const c = navigator.contacts; c.select(['email'])",
		"const {contacts} = navigator; contacts.select(['email'])",
		"const {contacts: c} = window.navigator; c.select(['email'])",
		"const nav = navigator; nav.contacts.select(['email'])",
		"const nav = navigator; 'contacts' in nav",
		"const nav = navigator; 'select' in nav.contacts",
		"const c = navigator.contacts; 'select' in c",
		"const s = navigator.contacts.select.bind(navigator.contacts); s(['email'])",
		"const s = navigator.contacts.select; s.call(navigator.contacts, ['email'])",
	}
	for _, code := range selects {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictSelect] != 1 || len(got) != 1 {
			t.Errorf("alias select %q: %v", code, got)
		}
	}
	// An alias shape on plain http is still the loud
	// insecure-context verdict.
	got := w25Verdicts("<script>const c = navigator.contacts; c.select(['email'])</script>",
		"http://app.example.test/x")
	if got[VerdictInsecureContext] != 1 || len(got) != 1 {
		t.Errorf("alias insecure: %v", got)
	}
	// Direct and alias forms aggregate.
	got = w25Verdicts("<script>navigator.contacts.select(['email']);"+
		"const c = navigator.contacts; c.select(['email'])</script>", w25HTTPS)
	if got[VerdictSelect] != 2 {
		t.Errorf("aggregation: %v", got)
	}
}

func TestWave44LookalikesInert(t *testing.T) {
	none := []string{
		"foo(navigator).contacts.select(['email'])",
		// Unbound method call throws in browsers.
		"const s = navigator.contacts.select; s(['email'])",
		"x.c = navigator.contacts; x.c.select(['email'])",
		"const c = foo.contacts; c.select(['email'])",
		"navigator.contacts.select.call2(navigator.contacts, ['email'])",
		"navigator.contacts.select.bindx(navigator.contacts)(['email'])",
		"const n = navigator.contacts.select.length; n.call(x)",
		"('contacts') in foo",
		"'contacts' in (foo)",
	}
	for _, code := range none {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); len(got) != 0 {
			t.Errorf("lookalike %q: %v, want none", code, got)
		}
	}
}
