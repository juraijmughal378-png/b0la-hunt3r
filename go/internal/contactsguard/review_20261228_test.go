package contactsguard

import "testing"

// Review 2026-12-28: Reflect.apply(navigator.contacts.select,
// navigator.contacts, [...]) really invokes the Contact
// Picker with the correct receiver (verified JS semantics:
// Reflect.apply is Function.prototype.apply without the
// method lookup), but the scan only knew direct and
// .call/.apply/.bind spellings, so this spelling evaded
// inventory entirely. The same holds for getProperties and
// for the tracked-alias forms.
func TestReview20261228ReflectApply(t *testing.T) {
	selects := []string{
		"Reflect.apply(navigator.contacts.select, navigator.contacts, [['email']])",
		"window.Reflect.apply(window.navigator.contacts.select, navigator.contacts, [['email']])",
		"Reflect.apply(navigator['con'+'tacts']['sel'+'ect'], navigator.contacts, [['email']])",
		"const c = navigator.contacts; Reflect.apply(c.select, c, [['email']])",
		"const nav = navigator; Reflect.apply(nav.contacts.select, nav.contacts, [['email']])",
		"const s = navigator.contacts.select; Reflect.apply(s, navigator.contacts, [['email']])",
		// Bound extracted method via Reflect: counted once.
		"const s = navigator.contacts.select.bind(navigator.contacts); Reflect.apply(s, navigator.contacts, [['email']])",
	}
	for _, code := range selects {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictSelect] != 1 || len(got) != 1 {
			t.Errorf("Reflect.apply select %q: %v, want one select", code, got)
		}
	}
	props := "Reflect.apply(navigator.contacts.getProperties, navigator.contacts, [])"
	if got := w25Verdicts("<script>"+props+"</script>", w25HTTPS); got[VerdictProperties] != 1 || len(got) != 1 {
		t.Errorf("Reflect.apply getProperties: %v, want one properties", got)
	}
	// On plain http the Reflect spelling is still loud.
	got := w25Verdicts("<script>"+selects[0]+"</script>", "http://app.example.test/x")
	if got[VerdictInsecureContext] != 1 || len(got) != 1 {
		t.Errorf("Reflect.apply insecure: %v, want one insecure", got)
	}
	// Positive control: the direct call still inventories.
	if got := w25Verdicts("<script>"+w25Call+"</script>", w25HTTPS); got[VerdictSelect] != 1 {
		t.Errorf("positive control direct select: %v", got)
	}
	// Lookalikes stay inert: another object's method, a
	// longer method name, and Reflect on a non-contacts
	// receiver are not the Contact Picker.
	for _, code := range []string{
		"Reflect.apply(foo.contacts.select, foo.contacts, [['email']])",
		"Reflect.apply(navigator.contacts.select2, navigator.contacts, [['email']])",
		"foo.Reflect.apply(navigator.contacts.select, navigator.contacts, [['email']])",
		"const c = foo.contacts; Reflect.apply(c.select, c, [['email']])",
	} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); len(got) != 0 {
			t.Errorf("lookalike %q: %v, want none", code, got)
		}
	}
}
