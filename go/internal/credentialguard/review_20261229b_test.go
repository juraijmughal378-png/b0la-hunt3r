package credentialguard

import "testing"

// Review 2026-12-29 lane AC second pass: a nested
// destructure whose navigator entry is not first (or
// whose credentials entry is not first inside it, or
// is a duplicate second navigator entry) carried the
// credentials object past the alias inventory, while
// the plain nested spelling was tracked.
func TestReview20261229bNestedDestructurePosition(t *testing.T) {
	live := map[string]string{
		"outer second": `<script>const {location:l,navigator:{credentials:c}}=window; c.get({password:true})</script>`,
		"inner second": `<script>const {navigator:{language:l,credentials:c}}=window; c.get({password:true})</script>`,
		"duplicate":    `<script>const {navigator:{credentials:c},navigator:{credentials:d}}=window; d.get({password:true})</script>`,
		// Positive control: plain nested spelling.
		"plain nested": `<script>const {navigator:{credentials:c}}=window; c.get({password:true})</script>`,
	}
	for name, body := range live {
		entries := review28Entries(body)
		if len(entries) != 1 || entries[0].Verdict != VerdictGet ||
			len(entries[0].Shapes) != 1 || entries[0].Shapes[0] != "credentials.get:password" {
			t.Errorf("%s: entries = %+v, want password get", name, entries)
		}
	}
	quiet := map[string]string{
		"fake outer": `<script>const {location:l,navigator:{credentials:c}}=fake; c.get({password:true})</script>`,
		"case key":   `<script>const {Navigator:{credentials:c}}=window; c.get({password:true})</script>`,
	}
	for name, body := range quiet {
		if entries := review28Entries(body); len(entries) != 0 {
			t.Errorf("%s flagged: %+v", name, entries)
		}
	}
}
