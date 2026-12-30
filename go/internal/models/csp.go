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
	// StyleSrcSet records that a style directive
	// (style-src/-elem/-attr) was present, so merging
	// can tell a strict style policy from a policy
	// that restricts no styles at all (wave 63).
	StyleSrcSet       bool
	ObjectSrcNone     bool
	BaseURISet        bool
	FrameAncestorsSet bool
	FormActionSet     bool
	UpgradeInsecure   bool
	TrustedTypes      bool
}

// ParseCSPShape reduces one raw CSP header value (or a
// meta-delivered policy) to its shape. Directive names
// and source keywords are matched case-insensitively;
// host sources, nonces and hashes are recognised only as
// categories — their text is never retained.
func ParseCSPShape(raw string) CSPShape {
	// Duplicate CSP headers combined by an intermediary (or
	// a hand-joined export) arrive comma-joined: each comma
	// part is its own policy and browsers intersect them.
	if strings.Contains(raw, ",") {
		var merged CSPShape
		found := false
		for _, policy := range strings.Split(raw, ",") {
			if strings.TrimSpace(policy) == "" {
				continue
			}
			shape := parseSingleCSPShape(policy)
			if !found {
				merged, found = shape, true
			} else {
				merged = MergeCSPShapes(merged, shape)
			}
		}
		if found {
			return merged
		}
		return CSPShape{}
	}
	return parseSingleCSPShape(raw)
}

func parseSingleCSPShape(raw string) CSPShape {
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
		case isWildcardSource(src):
			shape.ScriptWildcard = true
		case src == "data:" || src == "blob:":
			shape.ScriptDataBlob = true
		case src == "'strict-dynamic'":
			shape.ScriptStrictDynamic = true
		case isNonceOrHashSource(src):
			shape.ScriptNonceOrHash = true
		}
	}
	// Inline event handlers follow script-src-attr, falling
	// back to script-src then default-src: an attr-level
	// 'unsafe-inline' is inline script execution even when
	// script-src itself is strict.
	if attr, ok := firstDirective(directives, "script-src-attr", "script-src", "default-src"); ok {
		for _, src := range attr {
			if src == "'unsafe-inline'" {
				shape.ScriptUnsafeInline = true
			}
		}
	}
	// script-src-elem governs script elements directly:
	// its 'unsafe-inline'/wildcard/data: grants count
	// even when script-src itself is strict.
	elemWildcard := false
	for _, src := range directives["script-src-elem"] {
		switch {
		case src == "'unsafe-inline'":
			shape.ScriptUnsafeInline = true
		case src == "data:" || src == "blob:":
			shape.ScriptDataBlob = true
		case isWildcardSource(src):
			elemWildcard = true
		}
	}
	// CSP3: 'strict-dynamic' with a nonce/hash makes
	// browsers ignore the host/scheme allowlist, so a
	// scheme-source like https: in the same directive is
	// only a legacy fallback, not a wildcard hole. A
	// wildcard in script-src-elem still counts: that
	// directive governs elements directly.
	if shape.ScriptStrictDynamic && shape.ScriptNonceOrHash {
		shape.ScriptWildcard = elemWildcard
	} else if elemWildcard {
		shape.ScriptWildcard = true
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
	// style-src-elem / style-src-attr refine the style policy
	// the same way; either granting 'unsafe-inline' counts.
	for _, name := range []string{"style-src-elem", "style-src-attr"} {
		if _, ok := directives[name]; ok {
			styleSet = true
		}
		for _, src := range directives[name] {
			if src == "'unsafe-inline'" {
				shape.StyleUnsafeInline = true
			}
		}
	}
	shape.StyleSrcSet = styleSet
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

func firstDirective(directives map[string][]string, names ...string) ([]string, bool) {
	for _, name := range names {
		if sources, ok := directives[name]; ok {
			return sources, true
		}
	}
	return nil, false
}

// isWildcardSource reports whether a source allows
// scripts from any host: the bare *, a bare scheme-source
// (https:/http:, wave8), or a host-source whose host is
// the wildcard (https://*, *:8080, wave12). A subdomain
// wildcard (*.example.com) or a specific host on any
// port (cdn.example.com:*) is not a wildcard.
func isWildcardSource(src string) bool {
	if src == "*" || src == "https:" || src == "http:" {
		return true
	}
	host := src
	for _, scheme := range []string{"https://", "http://"} {
		host = strings.TrimPrefix(host, scheme)
	}
	if !strings.HasPrefix(host, "*") {
		return false
	}
	rest := host[1:]
	return rest == "" || strings.HasPrefix(rest, ":") ||
		strings.HasPrefix(rest, "/")
}

// isNonceOrHashSource requires a well-formed quoted value:
// 'nonce-' with no value, a missing closing quote or
// non-base64 bytes earn no nonce protection in a browser
// and must not earn the shape here.
func isNonceOrHashSource(src string) bool {
	for _, prefix := range []string{"'nonce-", "'sha256-", "'sha384-", "'sha512-"} {
		if !strings.HasPrefix(src, prefix) {
			continue
		}
		value := strings.TrimSuffix(src[len(prefix):], "'")
		if value == src[len(prefix):] || value == "" {
			return false // no closing quote, or empty value
		}
		for i := 0; i < len(value); i++ {
			c := value[i]
			if !(('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') ||
				('0' <= c && c <= '9') || c == '+' || c == '/' ||
				c == '-' || c == '_' || c == '=') {
				return false
			}
		}
		return true
	}
	return false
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
	// A policy with no effective script directive restricts
	// no scripts: it permits whatever the other policy
	// permits, so permissive shapes survive merging with it.
	// (Plain AND erased them, hiding unsafe-inline behind an
	// unrelated img-src policy.) With neither policy setting
	// a script directive the merged shape stays unset.
	aSet := a.ScriptSrcSet || a.DefaultSrcSet
	bSet := b.ScriptSrcSet || b.DefaultSrcSet
	permit := func(av, bv bool) bool {
		return (av || !aSet) && (bv || !bSet) && (aSet || bSet)
	}
	// Style follows the same rule: a policy with no
	// style/default directive restricts no styles, so
	// it cannot erase the other's 'unsafe-inline'.
	// A legacy shape may carry the flag with no
	// set-marker; the flag itself then counts as set.
	aStyleSet := a.StyleSrcSet || a.DefaultSrcSet
	bStyleSet := b.StyleSrcSet || b.DefaultSrcSet
	stylePermit := (a.StyleUnsafeInline || !aStyleSet) &&
		(b.StyleUnsafeInline || !bStyleSet) &&
		(aStyleSet || bStyleSet || a.StyleUnsafeInline || b.StyleUnsafeInline)
	return CSPShape{
		ScriptSrcSet:        a.ScriptSrcSet || b.ScriptSrcSet,
		DefaultSrcSet:       a.DefaultSrcSet || b.DefaultSrcSet,
		ScriptUnsafeInline:  permit(a.ScriptUnsafeInline, b.ScriptUnsafeInline),
		ScriptUnsafeEval:    permit(a.ScriptUnsafeEval, b.ScriptUnsafeEval),
		ScriptWildcard:      permit(a.ScriptWildcard, b.ScriptWildcard),
		ScriptDataBlob:      permit(a.ScriptDataBlob, b.ScriptDataBlob),
		ScriptNonceOrHash:   a.ScriptNonceOrHash || b.ScriptNonceOrHash,
		ScriptStrictDynamic: a.ScriptStrictDynamic || b.ScriptStrictDynamic,
		StyleUnsafeInline:   stylePermit,
		StyleSrcSet:         a.StyleSrcSet || b.StyleSrcSet,
		ObjectSrcNone:       a.ObjectSrcNone || b.ObjectSrcNone,
		BaseURISet:          a.BaseURISet || b.BaseURISet,
		FrameAncestorsSet:   a.FrameAncestorsSet || b.FrameAncestorsSet,
		FormActionSet:       a.FormActionSet || b.FormActionSet,
		UpgradeInsecure:     a.UpgradeInsecure || b.UpgradeInsecure,
		TrustedTypes:        a.TrustedTypes || b.TrustedTypes,
	}
}
