package credentialguard

import "testing"

// Review 2026-12-29 lane H: parenthesised calls through
// tracked aliases keep their receiver — (c.get)(),
// (g.call)(...) and new (P)() are the same shapes as the
// plain spellings the direct pattern already inventories.
// A bare parenthesised reference and a fake receiver stay
// quiet.
func TestReview20261229ParenthesisedAliasCalls(t *testing.T) {
	live := map[string]struct{ body, verdict, shape string }{
		"cred alias": {
			`<script>const c=navigator.credentials; (c.get)({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"method alias": {
			`<script>const g=navigator.credentials.get; (g.call)(navigator.credentials,{password:true})</script>`,
			VerdictGet, "credentials.get:password"},
		"ctor alias": {
			`<script>const P=PasswordCredential; navigator.credentials.store(new (P)({id:uid}))</script>`,
			VerdictPasswordCredential, "credentials.store:password-credential"},
		// Positive control: plain alias spelling still fires.
		"plain alias": {
			`<script>const c=navigator.credentials; c.get({password:true})</script>`,
			VerdictGet, "credentials.get:password"},
	}
	for name, tc := range live {
		entries := review28Entries(tc.body)
		if len(entries) != 1 || entries[0].Verdict != tc.verdict ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != tc.shape {
			t.Errorf("%s: entries = %+v, want %s %s", name, entries, tc.verdict, tc.shape)
		}
	}
	quiet := map[string]string{
		"bare reference": `<script>const c=navigator.credentials; const g=(c.get);</script>`,
		"fake receiver":  `<script>const c=fake; (c.get)({password:true})</script>`,
		"lookalike":      `<script>const c=navigator.credentials; (c.getMore)({password:true})</script>`,
	}
	for name, body := range quiet {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s flagged: %+v", name, entries)
		}
	}
}
