package differ

// Rotation-container false-equal fix (2026-12-24, Lane Q;
// residual flagged by Lane J, audit docs/week5-fp-audit.md).
// Profile path only for the request-ID/tracking/timing
// classes: NormalizeBody/Diff (ProfileAuto) scalar behaviour
// and soft200's proof-grade normaliser are unchanged, and a
// profile equality stays triage evidence, never proof. The
// session/secret container guard lives in differ.go's base
// normaliser, because that is where those containers
// collapse; it only ever turns equalities into differences.
//
// The dangerous direction first. A container under a
// request-ID, tracking or timing label used to collapse
// wholesale on the strength of the label alone, so
// {"utm_source":{"note":"alice private balance 1250"}}
// compared EQUAL to the bob/9750 body — the exact class
// Lane J fixed for ad containers. The fix mirrors the ad
// guard: inside such a container only known rotation fields
// for that class collapse (value/id/trace fields, campaign
// fields, timing fields), and only when the value is not
// private-shaped (canary, email, private/account
// vocabulary — the adMetaPrivate guard, digits allowed:
// IDs, timestamps and campaign names are full of them). Any
// other key (note, owner, email, balance, anything
// unrecognised) is recursed into with the ordinary profile
// rules and preserved. A container whose every field
// collapsed still renders as the bare placeholder, so
// value-object and count rotation stay equal; a container
// carrying preserved content renders with it visible.
//
// Scalars under these labels are unchanged: the label is
// trusted for a scalar value, as before (a utm_medium of
// "email" is a channel, not a person; a duration_ms number
// is the measurement). The guard is for the container
// shape, where extra fields have no business hiding.
//
// Trade-off, stated plainly: this errs false-DIFFERENT. A
// known field carrying private vocabulary (utm medium
// "email" inside a value object, a campaign named for a
// bank) no longer collapses, and a rotation payload with
// unrecognised field names keeps those fields as
// differences. The residual false-equal is the ad one:
// differing plain prose with no private marker, email or
// canary inside a known rotation field still collapses —
// no rule separates it from a rotating campaign name.

import (
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

// rotationContainerFields are the known rotation fields per
// placeholder class, by snake name. A field not listed here
// (and not matching the class rules in
// isRotationContainerField) is not trusted as rotation
// content at all.
var rotationContainerFields = map[string]map[string]bool{
	MaskRequestID: {
		"value": true, "val": true, "id": true, "uuid": true,
		"guid": true, "hex": true, "trace_id": true,
		"span_id": true, "parent_span_id": true,
		"parent_id": true, "request_id": true,
		"correlation_id": true, "x_request_id": true,
		"traceparent": true, "tracestate": true,
		"flags": true, "sampled": true, "version": true,
		"format": true, "type": true, "kind": true,
		"b3": true,
	},
	MaskTracking: {
		"value": true, "val": true, "id": true,
		"source": true, "medium": true, "campaign": true,
		"term": true, "content": true, "name": true,
		"channel": true, "network": true, "provider": true,
		"click_id": true, "ref": true, "type": true,
		"format": true, "version": true, "url": true,
		"landing_url": true, "click_url": true,
	},
	MaskElapsed: {
		"value": true, "val": true, "ms": true,
		"milliseconds": true, "seconds": true, "secs": true,
		"duration": true, "elapsed": true, "latency": true,
		"took": true, "time": true, "timestamp": true,
		"at": true, "unit": true, "units": true,
		"type": true, "format": true, "version": true,
		"total": true, "server_time": true,
		"response_time": true, "request_time": true,
		"processing_time": true,
	},
}

// isRotationContainerField reports whether a field inside a
// rotation container is a known rotation field for the
// container's class: the listed names, plus the class's own
// field classifier (a nested utm_* / *_trace_id /
// *_duration_ms field), plus any *_ms timing breakdown
// field inside a timing container. An id inside a timing
// container is deliberately not a timing field.
func isRotationContainerField(placeholder, key string) bool {
	snake := snakeKey(key)
	if rotationContainerFields[placeholder][snake] {
		return true
	}
	switch placeholder {
	case MaskRequestID:
		return isRequestIDKey(snake, compactKey(snake))
	case MaskTracking:
		return isTrackingKey(snake, compactKey(snake))
	case MaskElapsed:
		return isTimingKey(snake, compactKey(snake)) ||
			strings.HasSuffix(snake, "_ms")
	}
	return false
}

// maskRotationValue masks one JSON container sitting under
// a request-ID/tracking/timing key (or nested inside one)
// and reports whether it collapsed completely, mirroring
// maskAdValue. Only a completely collapsed container
// renders as the bare placeholder; anything preserved — a
// private-shaped string, an unrecognised key, a
// null/bool/empty state — stays visible in the rendering
// so the two sides can differ on it.
func maskRotationValue(placeholder string, value any, depth int) (any, bool) {
	if depth > maxNormalizeDepth {
		return value, false
	}
	switch v := value.(type) {
	case *jsonx.Object:
		if v == nil {
			return value, false
		}
		out := &jsonx.Object{Values: make(map[string]any, len(v.Keys))}
		complete := true
		for _, key := range v.Keys {
			out.Keys = append(out.Keys, key)
			masked, collapsed := maskRotationField(
				placeholder, key, v.Values[key], depth)
			out.Values[key] = masked
			if !collapsed {
				complete = false
			}
		}
		if complete {
			return placeholder, true
		}
		return out, false
	case map[string]any:
		if v == nil {
			return value, false
		}
		out := make(map[string]any, len(v))
		complete := true
		for key, child := range v {
			masked, collapsed := maskRotationField(
				placeholder, key, child, depth)
			out[key] = masked
			if !collapsed {
				complete = false
			}
		}
		if complete {
			return placeholder, true
		}
		return out, false
	case []any:
		out := make([]any, len(v))
		complete := true
		for i, item := range v {
			masked, collapsed := maskRotationItem(
				placeholder, item, depth+1)
			out[i] = masked
			if !collapsed {
				complete = false
			}
		}
		if complete {
			// Count rotation is noise: one value vs three
			// still compares equal, as with ad slots.
			return placeholder, true
		}
		return out, false
	default:
		return value, false
	}
}

// maskRotationField masks one field inside a rotation
// container. A known rotation field collapses under the
// private-shape guard; an unrecognised key is recursed into
// with the ordinary profile rules — preserved, with any
// nested profile-masked fields (request IDs, cursors, a
// nested ad slot) still masked on their own terms.
func maskRotationField(placeholder, key string, child any, depth int) (any, bool) {
	if !isRotationContainerField(placeholder, key) {
		return profileMaskValue(child, depth+1, key), false
	}
	return maskRotationItem(placeholder, child, depth+1)
}

// maskRotationItem masks a value already trusted as
// rotation content by its field name (or an array element
// of a rotation container, where the container label is
// the only name there is): scalars collapse under the
// private-shape guard, containers recurse field by field
// so a private field smuggled inside a known field stays
// visible, and null/bool/empty states are preserved.
func maskRotationItem(placeholder string, value any, depth int) (any, bool) {
	if depth > maxNormalizeDepth {
		return value, false
	}
	switch v := value.(type) {
	case nil, bool:
		return value, false // state, not a rotating value
	case string:
		if strings.TrimSpace(v) == "" || adMetaPrivate(v) {
			return value, false
		}
		return placeholder, true
	case *jsonx.Object, map[string]any, []any:
		return maskRotationValue(placeholder, value, depth)
	default:
		// A number under a known rotation field (or in a
		// rotation array) is the measurement / numeric ID
		// itself and collapses, as a scalar under the
		// label does.
		return placeholder, true
	}
}
