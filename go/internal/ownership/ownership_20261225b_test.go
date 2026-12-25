package ownership

// Lane AF (2026-12-25): envelope-only shell slices must
// not mark an object shared. The path-ID body already had
// the shell rule, but a body-extracted slice such as
// {"id":42,"success":true} still earned a content hash
// (and an envelope-only core), so two identities receiving
// identical shells marked alice's private object shared
// and the access matrix downgraded it to allowed.

import "testing"

func TestLaneAF20261225EnvelopeShellSliceNotShared(t *testing.T) {
	cases := []struct{ name, url, aliceBody, bobBody string }{
		{"success list slice", "http://127.0.0.1:8888/api/things",
			`[{"id":42,"success":true}]`, `[{"id":42,"success":true}]`},
		{"message/code list slice", "http://127.0.0.1:8888/api/things",
			`[{"id":42,"message":"ok","code":200}]`,
			`[{"id":42,"message":"ok","code":200}]`},
		{"status list slice", "http://127.0.0.1:8888/api/things",
			`[{"id":42,"status":"ok"}]`, `[{"id":42,"status":"ok"}]`},
		{"success detail slice", "http://127.0.0.1:8888/api/things/42",
			`{"id":42,"success":true}`, `{"id":42,"success":true}`},
		{"status detail body", "http://127.0.0.1:8888/api/things/42",
			`{"id":42,"status":"ok"}`, `{"id":42,"status":"ok"}`},
		{"result detail body", "http://127.0.0.1:8888/api/things/42",
			`{"id":42,"result":"success"}`, `{"id":42,"result":"success"}`},
		// Differing representations whose only agreement is
		// the envelope core must not core-match as shared.
		{"envelope core representations", "http://127.0.0.1:8888/api/things",
			`[{"id":42,"success":true,"message":"ok","tags":["a"]}]`,
			`[{"id":42,"success":true,"message":"ok"}]`},
	}
	for _, c := range cases {
		m := NewOwnershipMap()
		m.Observe(exchange("alice", "GET", c.url, "", c.aliceBody, 200))
		m.Observe(exchange("bob", "GET", c.url, "", c.bobBody, 200))
		if m.IsShared("42") {
			t.Errorf("%s: identical shells marked 42 shared (families %v)",
				c.name, m.SharedFamilies("42"))
		}
	}
	// Genuine identical content still marks shared, in a
	// list slice and at the detail URL.
	for _, c := range []struct{ url, body string }{
		{"http://127.0.0.1:8888/api/things",
			`[{"id":42,"name":"public thing","caption":"for everyone"}]`},
		{"http://127.0.0.1:8888/api/things/42",
			`{"id":42,"name":"public thing","caption":"for everyone"}`},
	} {
		m := NewOwnershipMap()
		m.Observe(exchange("alice", "GET", c.url, "", c.body, 200))
		m.Observe(exchange("bob", "GET", c.url, "", c.body, 200))
		if !m.IsShared("42") {
			t.Errorf("genuine shared content at %s no longer marks 42 shared", c.url)
		}
	}
}
