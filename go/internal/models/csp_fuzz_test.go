package models

import "testing"

// FuzzParseCSPShape: arbitrary policy text must never
// panic the shape parser, and merging two shapes must
// stay within boolean categories (no text can leak —
// the shape type has no string fields by construction).
func FuzzParseCSPShape(f *testing.F) {
	f.Add("default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'")
	f.Add("script-src 'unsafe-inline' 'unsafe-eval' * data: blob:")
	f.Add("")
	f.Add(";;;")
	f.Fuzz(func(t *testing.T, raw string) {
		shape := ParseCSPShape(raw)
		merged := MergeCSPShapes(shape, ParseCSPShape(raw))
		// Intersection with itself is itself for the
		// permissive flags.
		if merged.ScriptUnsafeInline != shape.ScriptUnsafeInline ||
			merged.ScriptWildcard != shape.ScriptWildcard {
			t.Fatalf("self-merge changed shape: %+v -> %+v", shape, merged)
		}
	})
}
