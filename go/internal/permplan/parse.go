package permplan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// maxRequestBytes bounds ParseRequest input.
const maxRequestBytes = 4 << 20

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
// silently carried or silently dropped; duplicate keys are
// rejected, so the reviewed request is the request that
// runs; trailing data is rejected. Errors never echo
// values — an unknown field name is echoed only when it
// looks like a field name, so a secret pasted as a key is
// not leaked into logs.
func ParseRequest(raw []byte) (Request, error) {
	if len(raw) > maxRequestBytes {
		return Request{}, fmt.Errorf("permplan: request exceeds the %d-byte bound", maxRequestBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Request{}, fmt.Errorf("permplan: request is empty")
	}
	if key, dup := duplicateKey(raw); dup {
		return Request{}, fmt.Errorf("permplan: request has duplicate JSON key %s", fieldEcho(key))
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
		return Request{}, fmt.Errorf("permplan: request is not valid JSON: %w", err)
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

func fieldEcho(name string) string {
	if name == "" || len(name) > 40 {
		return `"<redacted>"`
	}
	for i, r := range name {
		if r >= 'a' && r <= 'z' || i > 0 && (r >= '0' && r <= '9' || r == '_') {
			continue
		}
		return `"<redacted>"`
	}
	return strconv.Quote(name)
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
