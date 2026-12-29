package ratelimit

import (
	"net/url"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: effectiveMethod applies method
// tunnelling, mirroring raceguard's pinned rule: a safe
// recorded verb (GET/HEAD) or POST carrying a mutating
// _method/method_override query parameter or override
// header is that mutating verb, so tunnelled hits group
// with plain ones instead of splitting under the served
// threshold. Safe or junk overrides change nothing; the
// first mutating candidate wins.
func effectiveMethod(ex models.Exchange, parsed *url.URL) string {
	method := normalizeMethod(ex.Method)
	mutating := map[string]bool{
		"POST": true, "PUT": true, "PATCH": true, "DELETE": true,
	}
	override := ""
	for _, pair := range strings.FieldsFunc(parsed.RawQuery,
		func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, found := strings.Cut(pair, "=")
		if !found {
			continue
		}
		key, err := url.QueryUnescape(k)
		if err != nil {
			continue
		}
		if strings.EqualFold(key, "_method") ||
			strings.EqualFold(key, "method_override") {
			if val, err := url.QueryUnescape(v); err == nil {
				if candidate := normalizeMethod(val); mutating[candidate] &&
					!mutating[override] {
					override = candidate
				}
			}
		}
	}
	if !mutating[override] {
		for _, h := range ex.RequestHeaders {
			if !h.Present {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(foldLookalikes(h.Name)))
			if name != "x-http-method-override" &&
				name != "x-method-override" && name != "x-http-method" {
				continue
			}
			for _, part := range strings.Split(h.Value, ",") {
				if candidate := normalizeMethod(part); mutating[candidate] {
					override = candidate
					break
				}
			}
			if mutating[override] {
				break
			}
		}
	}
	if !mutating[override] {
		return method
	}
	if method == "GET" || method == "HEAD" || method == "POST" {
		return override
	}
	return method
}
