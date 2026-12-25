package soft200

// Held-out probing (2026-12-25, Lane C): the proof-grade
// identical-body normaliser masked a volatile-labelled
// value wholesale, whatever its shape. A container under
// timestamp/csrf, prose under timestamp/request_id/etag,
// and a bool under etag all manufactured identical-body
// proof between bodies that differed in exactly that
// private content — the false-bypass direction. A volatile
// label now masks only a value shaped like the rotation it
// names; containers recurse (their inner volatile fields
// still mask), bool/null/empty states stay, and prose
// stays. Text ISO masking likewise merged appointment
// times; a schedule keyword before the time now refuses
// the mask, mirroring differ's text guard.

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// volatileValueMasks reports whether the value under a
// volatileKeys field may be masked for identical-body
// comparison. folded is the folded field name.
func volatileValueMasks(folded string, value any) bool {
	switch v := value.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return false
		}
		switch folded {
		case "timestamp", "servertime", "generatedat",
			"fetchedat", "respondedat":
			return timeShapedString(trimmed)
		case "etag":
			return etagShapedString(trimmed)
		default: // request/trace/span/correlation IDs, nonce, csrf
			// A rotating ID/token is one token; prose with
			// spaces is content the label was hiding.
			return !strings.ContainsAny(trimmed, " \t\r\n")
		}
	default:
		// Numbers mask (epoch server_time); bool/null and
		// containers are state/structure and never collapse
		// wholesale.
		_, isNumber := value.(json.Number)
		return isNumber && folded != "etag"
	}
}

// timeShapedString: ISO/RFC-1123/epoch spellings only.
func timeShapedString(s string) bool {
	if isoTimeRe.MatchString(s) && len(s) == len(isoTimeRe.FindString(s)) {
		return true
	}
	if _, err := time.Parse(time.RFC1123, s); err == nil {
		return true
	}
	// Epoch seconds/millis as a digit string.
	if len(s) == 10 || len(s) == 13 {
		if _, err := strconv.ParseInt(s, 10, 64); err == nil {
			return true
		}
	}
	return false
}

// etagShapedString mirrors differ's validator guard in
// miniature: quoted or opaque token carrying a digit or
// symbol; plain words and prose stay content.
func etagShapedString(s string) bool {
	if strings.ContainsAny(s, " \t\r\n@") {
		return false
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "W/"), "w/")
	quoted := len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"'
	inner := s
	if quoted {
		inner = s[1 : len(s)-1]
	} else if len(s) < 8 {
		return false
	}
	digits, letters, symbol := 0, 0, false
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		switch {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
			letters++
		case strings.IndexByte("-_.:~+/=", c) >= 0:
			symbol = true
		default:
			return false
		}
	}
	return digits > 0 && (letters > 0 || symbol) || symbol && letters > 0
}

// scheduleContextBefore mirrors differ's guard: a schedule
// keyword in the short window before an ISO time makes it
// the private event time, not fetch bookkeeping.
func scheduleContextBefore(s string, p int) bool {
	start := p - 48
	if start < 0 {
		start = 0
	}
	window := strings.ToLower(s[start:p])
	for _, word := range strings.FieldsFunc(window, func(r rune) bool {
		return r < 'a' || r > 'z'
	}) {
		switch word {
		case "appointment", "meeting", "deadline", "scheduled",
			"schedule", "due", "starts", "ends", "departure",
			"arrival", "birth", "checkin", "checkout":
			return true
		}
	}
	return strings.Contains(window, "check-in") ||
		strings.Contains(window, "check-out")
}

// maskTextISOTimes masks ISO times except in schedule
// context (see scheduleContextBefore).
func maskTextISOTimes(s string) string {
	locs := isoTimeRe.FindAllStringIndex(s, -1)
	if len(locs) == 0 {
		return s
	}
	var out strings.Builder
	pos := 0
	for _, loc := range locs {
		out.WriteString(s[pos:loc[0]])
		if scheduleContextBefore(s, loc[0]) {
			out.WriteString(s[loc[0]:loc[1]])
		} else {
			out.WriteString("<time>")
		}
		pos = loc[1]
	}
	out.WriteString(s[pos:])
	return out.String()
}
