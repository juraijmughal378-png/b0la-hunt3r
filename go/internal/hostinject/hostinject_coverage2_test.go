package hostinject

import (
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were onlyRefused's empty list
// and bodyParams' malformed JSON, walk depth cap,
// array walk and no-equals form body.
func TestOnlyRefusedEdges(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty statuses must not be refused-only")
	}
	if !onlyRefused([]int{403, 404}) {
		t.Fatalf("all-4xx must be refused-only")
	}
	if onlyRefused([]int{403, 500}) {
		t.Fatalf("4xx mixed with 5xx must not be refused-only")
	}
}

func TestBodyParamsEdges(t *testing.T) {
	if got := bodyParams("{bad json"); got != nil {
		t.Fatalf("malformed JSON = %+v", got)
	}
	if got := bodyParams("just some text"); got != nil {
		t.Fatalf("no-equals body = %+v", got)
	}
	if got := bodyParams(""); got != nil {
		t.Fatalf("empty body = %+v", got)
	}
	// String values inside arrays keep their field's
	// name.
	params := bodyParams(`{"hosts": ["evil.example.test", "other.example.test"]}`)
	if len(params) != 2 || params[0].name != "hosts" {
		t.Fatalf("array params = %+v", params)
	}
	// Seven nested objects: the walk bound (depth 6)
	// stops before the innermost host field.
	deep := strings.Repeat(`{"a":`, 7) + `{"host": "evil.example.test"}` + strings.Repeat(`}`, 7)
	if got := bodyParams(deep); len(got) != 0 {
		t.Fatalf("over-deep params = %+v, want none", got)
	}
	// Four deep is still collected (the innermost
	// object is walked at depth 2, its string at 1).
	shallow := strings.Repeat(`{"a":`, 4) + `{"host": "evil.example.test"}` + strings.Repeat(`}`, 4)
	if got := bodyParams(shallow); len(got) != 1 || got[0].name != "host" {
		t.Fatalf("depth-5 params = %+v", got)
	}
}
