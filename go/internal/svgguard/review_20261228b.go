package svgguard

import "strings"

// Review 2026-12-28b: an <animate>/<set> retargets the
// href of its target element — its parent, unless its
// own href/xlink:href names a target by fragment. Only
// a link navigates, so retargeting a circle/use/image/g
// href to javascript: runs nothing; the animate path
// fired on any parent and those blocks were loud
// false positives that never counted clean. scanSVG
// tracks the open-element stack so the parent is known.

// review28bAnimateTargetsLink reports whether an
// animate/set element's target can be a link: a link
// parent, or a fragment href naming the target element
// (which may be a link elsewhere in the document, so
// it stays loud wherever the animate sits).
func review28bAnimateTargetsLink(parent string, attrs []svgAttr, xml bool) bool {
	if parent == "a" || parent == "area" {
		return true
	}
	for _, attr := range attrs {
		attrName := attr.name
		if !xml {
			attrName = asciiLower(attrName)
		}
		if !isHrefAttr(attrName, xml) {
			continue
		}
		decoded, ok := decodeAttrValue(attr.value, xml)
		if !ok {
			continue
		}
		decoded = strings.TrimFunc(decoded,
			func(r rune) bool { return r <= ' ' })
		if len(decoded) > 1 && decoded[0] == '#' {
			return true
		}
	}
	return false
}

// review28bVoidHTML reports whether a tag is an HTML
// void element, which never opens (so it is never an
// animate element's parent in HTML content).
func review28bVoidHTML(local string) bool {
	switch local {
	case "area", "base", "br", "col", "embed", "hr", "img",
		"input", "link", "meta", "param", "source", "track",
		"wbr":
		return true
	}
	return false
}

// review28bPopTo pops the open-element stack up to and
// including the innermost element with the given local
// name, as a close tag does; an unmatched close tag
// pops nothing.
func review28bPopTo(stack []string, local string) []string {
	for k := len(stack) - 1; k >= 0; k-- {
		if stack[k] == local {
			return stack[:k]
		}
	}
	return stack
}
