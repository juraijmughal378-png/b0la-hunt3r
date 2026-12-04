package scope

import (
	"errors"
	"testing"
)

// Mirrors tests/test_scope.py case for case.

func TestLocalhostAllowed(t *testing.T) {
	got, err := DefaultScope().Check("http://localhost:8888")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "http://localhost:8888" {
		t.Fatalf("got %q, want %q", got, "http://localhost:8888")
	}
}

func TestLoopbackIPAllowed(t *testing.T) {
	got, err := DefaultScope().Check("http://127.0.0.1:3000")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "http://127.0.0.1:3000" {
		t.Fatalf("got %q, want %q", got, "http://127.0.0.1:3000")
	}
}

func TestExternalTargetRefused(t *testing.T) {
	_, err := DefaultScope().Check("https://example.com")
	var oos *OutOfScopeError
	if !errors.As(err, &oos) {
		t.Fatalf("got %v, want *OutOfScopeError", err)
	}
}

func TestExplicitAllowlistExtension(t *testing.T) {
	s := NewScope("lab.internal")
	got, err := s.Check("https://lab.internal")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "https://lab.internal" {
		t.Fatalf("got %q, want %q", got, "https://lab.internal")
	}
}
