package scope

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckEdges(t *testing.T) {
	s := DefaultScope()
	for _, ok := range []string{"http://localhost:3000/x", "127.0.0.1:8888", "http://[::1]/"} {
		if got, err := s.Check(ok); err != nil || got != ok {
			t.Errorf("Check(%s) = %q, %v", ok, got, err)
		}
	}
	for _, bad := range []string{"https://example.com/", "http://localhost.evil.test/", "http://127.0.0.1.evil.test/"} {
		_, err := s.Check(bad)
		var oos *OutOfScopeError
		if !errors.As(err, &oos) || !strings.Contains(err.Error(), "not in scope") {
			t.Errorf("Check(%s) err = %v", bad, err)
		}
	}
	custom := NewScope("lab.example.test")
	if _, err := custom.Check("http://LAB.example.test/x"); err != nil {
		t.Fatalf("custom scope case-insensitive host: %v", err)
	}
	if _, err := custom.Check("http://localhost/"); err == nil {
		t.Fatal("custom scope must not inherit defaults")
	}
}
