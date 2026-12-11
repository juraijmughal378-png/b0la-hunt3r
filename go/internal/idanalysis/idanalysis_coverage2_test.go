package idanalysis

import (
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were shape's short and other
// classes and entropyBits' empty pool.
func TestShapeShortAndOther(t *testing.T) {
	if got := shape("abc"); got != "short" {
		t.Fatalf("shape(abc) = %q, want short", got)
	}
	if got := shape("a1"); got != "short" {
		t.Fatalf("shape(a1) = %q, want short", got)
	}
	if got := shape("!!!"); got != "other" {
		t.Fatalf("shape(!!!) = %q, want other", got)
	}
	if got := shape("a-b_c.d"); got != "other" {
		t.Fatalf("shape(a-b_c.d) = %q, want other", got)
	}
	// The other classes still classify as before.
	if got := shape("1043"); got != "numeric" {
		t.Fatalf("shape(1043) = %q", got)
	}
	if got := shape("550e8400-e29b-41d4-a716-446655440000"); got != "uuid" {
		t.Fatalf("shape(uuid) = %q", got)
	}
	if got := shape("507f1f77bcf86cd799439011"); got != "hex" {
		t.Fatalf("shape(hex) = %q", got)
	}
	if got := shape("Ab3dEf9hJk2mNp4qRs6tUv8"); got != "token" {
		t.Fatalf("shape(token) = %q", got)
	}
}

func TestEntropyBitsEmpty(t *testing.T) {
	if got := entropyBits(nil); got != 0.0 {
		t.Fatalf("nil = %v", got)
	}
	if got := entropyBits([]string{""}); got != 0.0 {
		t.Fatalf("empty string = %v", got)
	}
	if got := entropyBits([]string{"aaaa"}); got != 0.0 {
		t.Fatalf("single-char pool = %v, want 0", got)
	}
}
