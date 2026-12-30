package ownership

// Lane CB wave11 (2026-12-30) second pass: a disguised
// envelope key must judge as the envelope key it imitates,
// exactly as a disguised ID field already does
// (owner_id<ZW>, 2026-12-26). {"id":42,"success<ZW>":true}
// counted "success<ZW>" as object content, so identical
// shells received by two identities marked the object
// shared and downgraded it to allowed-for-everyone.

import "testing"

func TestLaneCBWave11DisguisedEnvelopeShellNotShared(t *testing.T) {
	cases := []struct{ name, url, body string }{
		{"zero-width success list slice", "http://127.0.0.1:8888/api/things",
			"[{\"id\":42,\"success\u200b\":true}]"},
		{"fullwidth success detail body", "http://127.0.0.1:8888/api/things/42",
			"{\"id\":42,\"\uff53uccess\":true}"},
		{"homoglyph message detail body", "http://127.0.0.1:8888/api/things/42",
			"{\"id\":42,\"mess\u0430ge\":\"ok\",\"code\":200}"},
		{"combining-mark status detail body", "http://127.0.0.1:8888/api/things/42",
			"{\"id\":42,\"status\u0301\":\"ok\"}"},
	}
	for _, c := range cases {
		m := NewOwnershipMap()
		m.Observe(exchange("alice", "GET", c.url, "", c.body, 200))
		m.Observe(exchange("bob", "GET", c.url, "", c.body, 200))
		if m.IsShared("42") {
			t.Errorf("%s: identical disguised-envelope shells marked 42 shared (families %v)",
				c.name, m.SharedFamilies("42"))
		}
	}
	// Positive control: genuine identical content beside a
	// disguised envelope key still marks shared.
	body := "[{\"id\":42,\"success\u200b\":true,\"name\":\"public thing\",\"caption\":\"for everyone\"}]"
	m := NewOwnershipMap()
	m.Observe(exchange("alice", "GET", "http://127.0.0.1:8888/api/things", "", body, 200))
	m.Observe(exchange("bob", "GET", "http://127.0.0.1:8888/api/things", "", body, 200))
	if !m.IsShared("42") {
		t.Error("genuine shared content beside disguised envelope no longer marks 42 shared")
	}
}
