package credentialguard

import "testing"

// Review 2026-12-29 lane AU third pass: the navigator
// object itself reached through Reflect.get(window,
// "navigator") carried credentials.get past the
// inventory, while Reflect.get(navigator,
// "credentials") was already resolved. A fake global
// or a case-variant member name stays quiet.
func TestReview20261229cReflectGetNavigator(t *testing.T) {
	live := map[string]string{
		"window":     `<script>Reflect.get(window,"navigator").credentials.get({password:true})</script>`,
		"globalThis": `<script>Reflect.get(globalThis,"navi"+"gator").credentials.get({password:true})</script>`,
		"self store": `<script>Reflect.get(self,"navigator").credentials.store(new PasswordCredential({id:"u",password:"p"}))</script>`,
		// Positive control: Reflect.get credentials form.
		"reflect credentials": `<script>Reflect.get(navigator,"credentials").get({password:true})</script>`,
	}
	for name, body := range live {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Hits != 1 {
			t.Errorf("%s: entries = %+v, want one hit", name, entries)
		}
	}
	quiet := map[string]string{
		"fake global": `<script>Reflect.get(fake,"navigator").credentials.get({password:true})</script>`,
		"case member": `<script>Reflect.get(window,"Navigator").credentials.get({password:true})</script>`,
		"other name":  `<script>Reflect.get(window,"location").credentials.get({password:true})</script>`,
	}
	for name, body := range quiet {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s flagged: %+v", name, entries)
		}
	}
}
