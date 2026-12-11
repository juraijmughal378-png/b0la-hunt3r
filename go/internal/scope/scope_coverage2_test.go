package scope

import (
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// only uncovered branch was Check's url.Parse error:
// a target whose host carries a control character
// fails parsing and is refused with an empty host.
func TestCheckUnparseableTarget(t *testing.T) {
	s := DefaultScope()
	if _, err := s.Check("http://ho\x7fst"); err == nil {
		t.Fatalf("unparseable target must be refused")
	} else if outErr, ok := err.(*OutOfScopeError); !ok || outErr.Host != "" {
		t.Fatalf("err = %v, want OutOfScopeError with empty host", err)
	}
	if got, err := s.Check("localhost:3000"); err != nil || got != "localhost:3000" {
		t.Fatalf("bare host = %q, %v", got, err)
	}
	if got, err := s.Check("LOCALHOST"); err != nil || got != "LOCALHOST" {
		t.Fatalf("upper-case host = %q, %v", got, err)
	}
	if _, err := s.Check("evil.example.test"); err == nil || !strings.Contains(err.Error(), "evil.example.test") {
		t.Fatalf("external err = %v, want the host named", err)
	}
}
