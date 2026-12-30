package models

import "testing"

func TestParseCSPShapeCategories(t *testing.T) {
	shape := ParseCSPShape("default-src 'self'; script-src 'nonce-SECRETNONCE' " +
		"'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; " +
		"base-uri 'self'; frame-ancestors 'none'; form-action 'self'; " +
		"upgrade-insecure-requests; require-trusted-types-for 'script'")
	if !shape.ScriptSrcSet || !shape.DefaultSrcSet || !shape.ScriptNonceOrHash ||
		!shape.ScriptStrictDynamic || !shape.ScriptUnsafeInline ||
		!shape.ObjectSrcNone || !shape.BaseURISet || !shape.FrameAncestorsSet ||
		!shape.FormActionSet || !shape.UpgradeInsecure || !shape.TrustedTypes {
		t.Fatalf("shape = %+v", shape)
	}
	// https: is a scheme-source wildcard (wave8), but
	// 'strict-dynamic' + nonce makes CSP3 browsers ignore
	// the host/scheme allowlist: legacy fallback only.
	if shape.ScriptWildcard {
		t.Fatalf("shape = %+v", shape)
	}
	// Without strict-dynamic/nonce the scheme-source
	// wildcard stands.
	if shape = ParseCSPShape("script-src https:"); !shape.ScriptWildcard {
		t.Fatalf("shape = %+v", shape)
	}
	// A wildcard in script-src-elem still counts even
	// under a strict script-src.
	if shape = ParseCSPShape("script-src 'nonce-x' 'strict-dynamic'; " +
		"script-src-elem *"); !shape.ScriptWildcard {
		t.Fatalf("shape = %+v", shape)
	}
	if shape.ScriptUnsafeEval || shape.ScriptDataBlob {
		t.Fatalf("shape = %+v", shape)
	}
}

func TestParseCSPShapeFallbackAndFirstWins(t *testing.T) {
	// No script-src: default-src is the effective script
	// policy. Duplicate directive: first occurrence wins.
	shape := ParseCSPShape("default-src * data:; default-src 'self'; style-src 'unsafe-inline'")
	if shape.ScriptSrcSet || !shape.DefaultSrcSet || !shape.ScriptWildcard ||
		!shape.ScriptDataBlob || !shape.StyleUnsafeInline {
		t.Fatalf("shape = %+v", shape)
	}
	// object-src absent + default-src 'none' counts.
	shape = ParseCSPShape("default-src 'none'")
	if !shape.ObjectSrcNone {
		t.Fatalf("shape = %+v", shape)
	}
	// Empty policy: nothing set.
	if shape = ParseCSPShape(""); shape != (CSPShape{}) {
		t.Fatalf("shape = %+v", shape)
	}
}

func TestMergeCSPShapesIntersection(t *testing.T) {
	permissive := ParseCSPShape("script-src 'unsafe-inline' *")
	restrictive := ParseCSPShape("script-src 'self'; object-src 'none'; frame-ancestors 'none'")
	merged := MergeCSPShapes(permissive, restrictive)
	if merged.ScriptUnsafeInline || merged.ScriptWildcard {
		t.Fatalf("intersection kept permissive shape: %+v", merged)
	}
	if !merged.ObjectSrcNone || !merged.FrameAncestorsSet {
		t.Fatalf("intersection lost restrictive shape: %+v", merged)
	}
}
