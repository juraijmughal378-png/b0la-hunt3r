package permplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// maxRequestBytes bounds ParseRequest input.
const maxRequestBytes = 4 << 20

// scrubDecodeError renders a decoder error without the
// numeric values it echoes verbatim (review 2026-12-29).
func scrubDecodeError(err error) string {
	msg := err.Error()
	var b strings.Builder
	for i := 0; i < len(msg); {
		if msg[i] >= '0' && msg[i] <= '9' {
			b.WriteString("<number>")
			for i < len(msg) && (msg[i] >= '0' && msg[i] <= '9' ||
				msg[i] == '.' || msg[i] == 'e' || msg[i] == 'E' ||
				msg[i] == '+' || msg[i] == '-') {
				i++
			}
			continue
		}
		b.WriteByte(msg[i])
		i++
	}
	return b.String()
}

// wire types mirror Request with strict JSON names.
// models.Operation has no JSON tags, so operations decode
// through wireOperation (method/path/operation_id) instead
// of accepting Go field spellings.
type wireOperation struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	OperationID string `json:"operation_id,omitempty"`
}

type wireRequest struct {
	Operations []wireOperation `json:"operations"`
	Identities []Identity      `json:"identities"`
	ObjectRefs []ObjectRef     `json:"object_refs,omitempty"`
	Options    Options         `json:"options,omitempty"`
}

// ParseRequest decodes a planner request from JSON.
//
// Strictness is a safety property here, mirroring planlint:
// unknown fields are rejected, so a credential field
// pasted into an identity ("token", "auth_headers",
// "cookie", "password") fails loudly instead of being
// silently carried or silently dropped; duplicate keys
// and case-variant field names are rejected, so the
// reviewed request is the request that runs, spelling
// included; trailing data is rejected. Errors never echo
// values — a key name is echoed only when it is a known
// schema or credential field name, so a secret pasted as
// a key is not leaked into logs.
func ParseRequest(raw []byte) (Request, error) {
	if len(raw) > maxRequestBytes {
		return Request{}, fmt.Errorf("permplan: request exceeds the %d-byte bound", maxRequestBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Request{}, fmt.Errorf("permplan: request is empty")
	}
	if !utf8.Valid(raw) {
		// encoding/json would coerce invalid bytes to
		// U+FFFD inside strings; the reviewed request
		// must be the request that runs.
		return Request{}, fmt.Errorf("permplan: request is not valid UTF-8")
	}
	if key, dup := duplicateKey(raw); dup {
		return Request{}, fmt.Errorf("permplan: request has duplicate JSON key %s", fieldEcho(key))
	}
	if err := validateExactKeys(raw); err != nil {
		return Request{}, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var wire wireRequest
	if err := dec.Decode(&wire); err != nil {
		if name, ok := unknownFieldName(err); ok {
			return Request{}, fmt.Errorf("permplan: request is not valid JSON: unknown field %s (credential fields are never accepted; identities are labels and privilege levels only)", fieldEcho(name))
		}
		// The decoder error can quote input offsets/types
		// but not values for type errors; syntax errors
		// name a byte offset. Neither echoes content.
		return Request{}, fmt.Errorf("permplan: request is not valid JSON: %s", scrubDecodeError(err))
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return Request{}, fmt.Errorf("permplan: request has trailing data after the JSON object")
	}
	req := Request{
		Identities: wire.Identities,
		ObjectRefs: wire.ObjectRefs,
		Options:    wire.Options,
	}
	for _, op := range wire.Operations {
		req.Operations = append(req.Operations, models.Operation{
			Method: op.Method, Path: op.Path, OperationID: op.OperationID,
		})
	}
	return req, nil
}

// ParseAndBuild is ParseRequest + BuildRequest.
func ParseAndBuild(raw []byte) (Plan, error) {
	req, err := ParseRequest(raw)
	if err != nil {
		return Plan{}, err
	}
	return BuildRequest(req)
}

// echoableFields are the only key names an error may
// quote: the request schema's own fields and the
// credential field names a rejection should name. Any
// other key — a secret pasted as a key merely looks like
// a field name — is redacted.
var echoableFields = map[string]bool{
	"operations": true, "identities": true, "object_refs": true,
	"options": true, "method": true, "path": true,
	"operation_id": true, "label": true, "privilege": true,
	"role": true, "anonymous": true, "location": true,
	"name": true, "no_path_inference": true,
	"exclude_param_names": true, "max_rows": true,
	"shared": true, "owner": true, "shared_with": true,
	"token": true, "auth_headers": true, "cookie": true,
	"password": true, "secret": true, "authorization": true,
	"api_key": true, "apikey": true, "access_token": true,
	"refresh_token": true, "private_key": true,
	"credentials": true, "auth": true, "session": true,
	"jwt": true, "bearer": true,
}

func fieldEcho(name string) string {
	if name == "" || len(name) > 40 || !echoableFields[foldKey(name)] {
		return `"<redacted>"`
	}
	for i, r := range name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' ||
			i > 0 && (r >= '0' && r <= '9' || r == '_') {
			continue
		}
		return `"<redacted>"`
	}
	return strconv.Quote(name)
}

// keySchema is the request's exact field-name schema.
// encoding/json matches struct fields case-insensitively,
// so without this walk a case-variant field ("Label",
// "Privilege") would be accepted despite the strict-names
// contract — the reviewed request must be the request
// that runs, spelling included.
type keySchema struct {
	fields map[string]*keySchema // object fields; nil if not an object
	elem   *keySchema            // array element; nil if not an array
}

var leafSchema = &keySchema{}

func objectSchema(fields map[string]*keySchema) *keySchema {
	return &keySchema{fields: fields}
}

var requestSchema = objectSchema(map[string]*keySchema{
	"operations": {elem: objectSchema(map[string]*keySchema{
		"method": leafSchema, "path": leafSchema, "operation_id": leafSchema,
	})},
	"identities": {elem: objectSchema(map[string]*keySchema{
		"label": leafSchema, "privilege": leafSchema,
		"role": leafSchema, "anonymous": leafSchema,
	})},
	"object_refs": {elem: objectSchema(map[string]*keySchema{
		"method": leafSchema, "path": leafSchema,
		"location": leafSchema, "name": leafSchema,
	})},
	"options": objectSchema(map[string]*keySchema{
		"no_path_inference": leafSchema, "exclude_param_names": leafSchema,
		"max_rows": leafSchema,
		"shared": {elem: objectSchema(map[string]*keySchema{
			"method": leafSchema, "path": leafSchema,
			"owner": leafSchema, "shared_with": leafSchema,
		})},
	}),
})

// validateExactKeys walks the raw JSON against
// requestSchema. A value whose shape does not match the
// schema is skipped whole — the struct decode then
// reports the type error. Recursion depth is bounded by
// the schema; skipping is iterative.
// errKeySchemaSyntax marks a JSON syntax error met during
// the exact-key walk: the walk stops (dec.More stays true
// after a token error, so continuing would spin) and the
// struct decode reports the syntax error itself.
var errKeySchemaSyntax = errors.New("permplan: key-schema walk met a syntax error")

func validateExactKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := validateValue(dec, requestSchema); err != nil && !errors.Is(err, errKeySchemaSyntax) {
		return err
	}
	return nil
}

func validateValue(dec *json.Decoder, schema *keySchema) error {
	tok, err := dec.Token()
	if err != nil {
		return errKeySchemaSyntax
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		if schema.fields == nil {
			return skipRest(dec)
		}
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return errKeySchemaSyntax
			}
			key, _ := keyTok.(string)
			child, known := schema.fields[key]
			if !known {
				return fmt.Errorf("permplan: request is not valid JSON: unknown field %s (field names are exact; credential fields are never accepted; identities are labels and privilege levels only)", fieldEcho(key))
			}
			if err := validateValue(dec, child); err != nil {
				return err
			}
		}
		_, _ = dec.Token() // closing brace
		return nil
	case '[':
		if schema.elem == nil {
			return skipRest(dec)
		}
		for dec.More() {
			if err := validateValue(dec, schema.elem); err != nil {
				return err
			}
		}
		_, _ = dec.Token() // closing bracket
		return nil
	default:
		return nil
	}
}

// skipRest consumes the remainder of a container whose
// opening delimiter was just read, iteratively.
func skipRest(dec *json.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return errKeySchemaSyntax
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
			case '}', ']':
				depth--
			}
		}
	}
	return nil
}

func unknownFieldName(err error) (string, bool) {
	const prefix = "json: unknown field "
	msg := err.Error()
	if !strings.HasPrefix(msg, prefix) {
		return "", false
	}
	name, uerr := strconv.Unquote(strings.TrimPrefix(msg, prefix))
	if uerr != nil {
		return "", false
	}
	return name, true
}

// duplicateKey scans raw JSON iteratively and reports the
// first object key repeating within its object, compared
// case-insensitively after escape decoding, as
// encoding/json matches struct fields. A syntax error
// reports no duplicate; Decode then judges.
func duplicateKey(raw []byte) (string, bool) {
	type frame struct {
		object       bool
		expectingKey bool
		keys         map[string]bool
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	var stack []frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectingKey = true
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", false
		}
		switch tok := tok.(type) {
		case json.Delim:
			switch tok {
			case '{', '[':
				if len(stack) >= 10000 {
					return "", false
				}
				f := frame{object: tok == '{', expectingKey: tok == '{'}
				if f.object {
					f.keys = make(map[string]bool)
				}
				stack = append(stack, f)
			case '}', ']':
				if len(stack) == 0 {
					return "", false
				}
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectingKey {
				folded := foldKey(tok)
				if stack[n-1].keys[folded] {
					return tok, true
				}
				stack[n-1].keys[folded] = true
				stack[n-1].expectingKey = false
			} else {
				valueDone()
			}
		default:
			valueDone()
		}
	}
}

func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case 'ſ':
			return 's'
		case 'K':
			return 'k'
		}
		return unicode.ToLower(r)
	}, s)
}

// MarshalJSON emits the same wire shape ParseRequest
// accepts (operations as method/path/operation_id), so a
// Request round-trips through JSON instead of leaking
// models.Operation's Go field names.
func (r Request) MarshalJSON() ([]byte, error) {
	wire := wireRequest{Identities: r.Identities, ObjectRefs: r.ObjectRefs, Options: r.Options}
	for _, op := range r.Operations {
		wire.Operations = append(wire.Operations, wireOperation{
			Method: op.Method, Path: op.Path, OperationID: op.OperationID,
		})
	}
	return json.Marshal(wire)
}
