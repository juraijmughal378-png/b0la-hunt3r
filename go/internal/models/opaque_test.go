package models

import "testing"

func TestIsOpaqueIDSegment(t *testing.T) {
	for _, seg := range []string{"wallet-abcdef-123", "a1b2c3d4e5", "-123456", "abc123-def456"} {
		if !IsOpaqueIDSegment(seg) {
			t.Errorf("%q should be opaque ID", seg)
		}
	}
	for _, seg := range []string{"users", "login", "v1", "oauth2", "well-known", "-123"} {
		if IsOpaqueIDSegment(seg) {
			t.Errorf("%q should stay a route word", seg)
		}
	}
}
