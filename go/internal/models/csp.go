package models

import "strings"

// CSPShape is the attribute-only record of one
// Content-Security-Policy header (2026-12-13), following
// the CookieFlags precedent: the policy value itself is
// never stored — it carries script nonces — so the
// recorder reduces it at capture time to directive
// categories and discards the text. Every field is a
// boolean, so a hand-edited or foreign export can assert
// shapes but cannot smuggle text (a nonce, a host list)
// through this record.
//
// Script* fields describe the effective script policy:
// script-src when present, else default-src (the CSP
// fallback). ScriptSrcSet/DefaultSrcSet record which
// directive supplied it. ObjectSrcNone is true when
// object-src is 'none', or object-src is absent and
// default-src is 'none'.
type CSPShape struct {
	ScriptSrcSet        bool
	DefaultSrcSet       bool
	ScriptUnsafeInline  bool
	ScriptUnsafeEval    bool
	ScriptWildcard      bool
	ScriptDataBlob      bool
	ScriptNonceOrHash   bool
	ScriptStrictDynamic bool
	StyleUnsafeInline   bool
	ObjectSrcNone       bool
	BaseURISet          bool
	FrameAncestorsSet   bool
	FormActionSet       bool
	UpgradeInsecure     bool
	TrustedTypes        bool
}

// ParseCSPShape reduces one raw CSP header value (or a
// meta-delivered policy) to its shape. Directive names
// and source keywords are matched case-insensitively;
// host sources, nonces and hashes are recognised only as
// categories — their text is never retained.
func ParseCSPShape(raw string) CSPShape {
	directives := map[string][]string{}
	for _, part := range strings.Split(raw, ";") {
		fields := strings.Fields(strings.TrimSpace(part))
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, dup := directives[name]; dup {
			continue // CSP: first occurrence wins
		}
		sources := make([]string, 0, len(fields)-1)
		for _, f := range fields[1:] {
			sources = append(sources, strings.ToLower(f))
		}
		directives[name] = sources
	}

	var shape CSPShape
	script, scriptSet := directives["script-src"]
	if !scriptSet {
		// script-src-elem falls back to script-src, then
		// default-src; a lone script-src-elem is the
		// effective script policy for elements.
		script, scriptSet = directives["script-src-elem"]
	}
	def, defSet := directives["default-src"]
	shape.ScriptSrcSet = scriptSet
	shape.DefaultSrcSet = defSet
	effective := script
	if !scriptSet {
		effective = def
	}
	for _, src := range effective {
		switch {
		case src == "'unsafe-inline'":
			shape.ScriptUnsafeInline = true
		case src == "'unsafe-eval'":
			shape.ScriptUnsafeEval = true
		case src == "*":
			shape.ScriptWildcard = true
		case src == "data:" || src == "blob:":
			shape.ScriptDataBlob = true
		case src == "'strict-dynamic'":
			shape.ScriptStrictDynamic = true
		case strings.HasPrefix(src, "'nonce-") ||
			strings.HasPrefix(src, "'sha256-") ||
			strings.HasPrefix(src, "'sha384-") ||
			strings.HasPrefix(src, "'sha512-"):
			shape.ScriptNonceOrHash = true
		}
	}
	style, styleSet := directives["style-src"]
	if !styleSet {
		style = def
	}
	for _, src := range style {
		if src == "'unsafe-inline'" {
			shape.StyleUnsafeInline = true
		}
	}
	if obj, ok := directives["object-src"]; ok {
		shape.ObjectSrcNone = onlyNone(obj)
	} else if defSet {
		shape.ObjectSrcNone = onlyNone(def)
	}
	_, shape.BaseURISet = directives["base-uri"]
	_, shape.FrameAncestorsSet = directives["frame-ancestors"]
	_, shape.FormActionSet = directives["form-action"]
	_, shape.UpgradeInsecure = directives["upgrade-insecure-requests"]
	_, shape.TrustedTypes = directives["require-trusted-types-for"]
	return shape
}

func onlyNone(sources []string) bool {
	if len(sources) == 0 {
		return false
	}
	for _, s := range sources {
		if s != "'none'" {
			return false
		}
	}
	return true
}

// MergeCSPShapes combines the shapes of duplicate CSP
// headers the way browsers combine duplicate policies:
// the effective policy is the intersection. A permissive
// script shape (unsafe-inline, wildcard, …) survives
// only when every policy permits it; a restrictive
// directive (object-src 'none', frame-ancestors, …)
// survives when any policy sets it.
func MergeCSPShapes(a, b CSPShape) CSPShape {
	return CSPShape{
		ScriptSrcSet:        a.ScriptSrcSet || b.ScriptSrcSet,
		DefaultSrcSet:       a.DefaultSrcSet || b.DefaultSrcSet,
		ScriptUnsafeInline:  a.ScriptUnsafeInline && b.ScriptUnsafeInline,
		ScriptUnsafeEval:    a.ScriptUnsafeEval && b.ScriptUnsafeEval,
		ScriptWildcard:      a.ScriptWildcard && b.ScriptWildcard,
		ScriptDataBlob:      a.ScriptDataBlob && b.ScriptDataBlob,
		ScriptNonceOrHash:   a.ScriptNonceOrHash || b.ScriptNonceOrHash,
		ScriptStrictDynamic: a.ScriptStrictDynamic || b.ScriptStrictDynamic,
		StyleUnsafeInline:   a.StyleUnsafeInline && b.StyleUnsafeInline,
		ObjectSrcNone:       a.ObjectSrcNone || b.ObjectSrcNone,
		BaseURISet:          a.BaseURISet || b.BaseURISet,
		FrameAncestorsSet:   a.FrameAncestorsSet || b.FrameAncestorsSet,
		FormActionSet:       a.FormActionSet || b.FormActionSet,
		UpgradeInsecure:     a.UpgradeInsecure || b.UpgradeInsecure,
		TrustedTypes:        a.TrustedTypes || b.TrustedTypes,
	}
}
