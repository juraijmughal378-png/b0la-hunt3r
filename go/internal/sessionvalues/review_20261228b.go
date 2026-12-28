package sessionvalues

import "strings"

// substituteMultipart refreshes session fields carried as
// multipart/form-data parts (the file-upload form
// spelling, review 2026-12-28 second pass). It reports
// whether the body is multipart-shaped at all: a body
// that opens with a boundary and a form-data part is
// returned with only the session part values replaced —
// every other byte, ordinary fields and file parts
// included, is preserved — and never falls through to
// the form-pair rewriter, which would mangle it. Prose
// that merely mentions a part shape is not multipart.
func (s *SessionValueStore) substituteMultipart(body string) (string, bool) {
	if !strings.HasPrefix(body, "--") {
		return body, false
	}
	firstLine, pos := nextLine(body, 0)
	boundary := strings.TrimRight(firstLine[2:], " \t")
	if boundary == "" || strings.HasSuffix(boundary, "--") ||
		strings.ContainsAny(boundary, " \t\"") || len(boundary) > 70 {
		return body, false
	}
	var out strings.Builder
	out.WriteString(body[:pos])
	parts := 0
	for pos < len(body) {
		// Part headers, one per line, ended by a blank line.
		headers := []string{}
		valueStart := -1
		for scan := pos; scan < len(body); {
			line, next := nextLine(body, scan)
			if line == "" {
				valueStart = next
				break
			}
			if len(headers) > 0 && (line[0] == ' ' || line[0] == '\t') {
				headers[len(headers)-1] += line // folded header
			} else {
				headers = append(headers, line)
			}
			if next <= scan {
				break
			}
			scan = next
		}
		name, isFile, isFormData := dispositionField(headers)
		if valueStart < 0 || !isFormData {
			if parts == 0 {
				return body, false // not multipart after all
			}
			out.WriteString(body[pos:])
			return out.String(), true
		}
		parts++
		valueEnd, delimEnd, closing := multipartValueEnd(body, valueStart, boundary)
		if valueEnd < 0 {
			out.WriteString(body[pos:])
			return out.String(), true
		}
		out.WriteString(body[pos:valueStart])
		value := body[valueStart:valueEnd]
		if sv, ok := s.values[normaliseName(name)]; ok && !isFile {
			value = sv.Value
		}
		out.WriteString(value)
		out.WriteString(body[valueEnd:delimEnd])
		pos = delimEnd
		if closing {
			out.WriteString(body[pos:])
			return out.String(), true
		}
	}
	return out.String(), parts > 0
}

// nextLine returns the line at pos without its ending
// (CRLF or LF) and the index just past the ending.
func nextLine(body string, pos int) (string, int) {
	if i := strings.IndexByte(body[pos:], '\n'); i >= 0 {
		return strings.TrimSuffix(body[pos:pos+i], "\r"), pos + i + 1
	}
	return strings.TrimSuffix(body[pos:], "\r"), len(body)
}

// dispositionField reads a part's Content-Disposition
// header: the field name, whether a filename parameter
// makes it a file part, and whether it is form-data.
func dispositionField(headers []string) (name string, isFile, isFormData bool) {
	for _, header := range headers {
		key, value, ok := strings.Cut(header, ":")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "content-disposition") {
			continue
		}
		params := splitParams(value)
		if len(params) == 0 || !strings.EqualFold(strings.TrimSpace(params[0]), "form-data") {
			return "", false, false
		}
		for _, param := range params[1:] {
			k, v, ok := strings.Cut(param, "=")
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "name":
				name = unquoteParam(strings.TrimSpace(v))
			case "filename", "filename*":
				isFile = true
			}
		}
		return name, isFile, true
	}
	return "", false, false
}

// splitParams splits a header value on ";" outside quotes.
func splitParams(value string) []string {
	parts := []string{}
	start, quoted := 0, false
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++ // escaped byte inside a quoted string
		case '"':
			quoted = !quoted
		case ';':
			if !quoted {
				parts = append(parts, value[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, value[start:])
}

func unquoteParam(v string) string {
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
		v = strings.ReplaceAll(v, `\"`, `"`)
		v = strings.ReplaceAll(v, `\\`, `\`)
	}
	return v
}

// multipartValueEnd finds the delimiter ending a part
// value: a line "--boundary" (closing when followed by
// "--"). It returns the value's end (the delimiter's
// line ending excluded), the index just past the
// delimiter line, and whether it closes the body; -1
// when no delimiter follows.
func multipartValueEnd(body string, from int, boundary string) (int, int, bool) {
	needle := "\n--" + boundary
	for search := from; ; {
		i := strings.Index(body[search:], needle)
		if i < 0 {
			return -1, -1, false
		}
		i += search
		after := i + len(needle)
		rest := body[after:]
		closing := strings.HasPrefix(rest, "--")
		if closing {
			rest = rest[2:]
		}
		rest = strings.TrimLeft(rest, " \t")
		if rest != "" && rest[0] != '\r' && rest[0] != '\n' {
			search = i + 1 // boundary lookalike inside the value
			continue
		}
		valueEnd := i
		if valueEnd > from && body[valueEnd-1] == '\r' {
			valueEnd-- // the CRLF belongs to the delimiter
		}
		_, delimEnd := nextLine(body, i+1)
		return valueEnd, delimEnd, closing
	}
}
