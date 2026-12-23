package models

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// Wave 19C (hash-only): OwnedObject and Finding carry
// the raw canary marker for the oracle, but default
// struct formatting and default JSON exported it —
// directly, by pointer, and nested in a slice, map or
// outer struct. Every rendering must carry only the
// marker's SHA-256 hash, with the other fields scrubbed
// of a smuggled marker. Storage is unchanged: the field
// itself still holds the raw marker for confirmation.

func wave19cHash(marker string) string {
	sum := sha256.Sum256([]byte(marker))
	return hex.EncodeToString(sum[:])
}

func TestWave19COwnedObjectAndFindingFormatHashOnly(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	marker := "b0la-canary-" + hexBody
	hash := wave19cHash(marker)
	// Hand-built structs with the marker smuggled into
	// binding fields must not leak it either.
	obj := OwnedObject{
		ObjectID: marker, OwnerLabel: "alice",
		SourceEndpoint: "/api/notes/" + marker,
		CanaryMarker:   marker,
	}
	finding := Finding{
		Title: "BOLA: bob read " + marker, OwnerLabel: "alice",
		AccessedAs: "bob", Endpoint: "/api/notes/" + hexBody,
		CanaryMarker: marker, Reproductions: 3,
	}
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))
	logger.Info("planted", "object", obj, "finding", finding)
	var jsonLogBuf bytes.Buffer
	slog.New(slog.NewJSONHandler(&jsonLogBuf, nil)).
		Info("planted", "object", obj, "finding", finding)

	jsonObj, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	jsonFinding, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	jsonKeyed, err := json.Marshal(map[OwnedObject]string{obj: "x"})
	if err != nil {
		t.Fatal(err)
	}
	jsonNested, err := json.Marshal(map[string]any{
		"objects":  []OwnedObject{obj},
		"findings": []*Finding{&finding},
		"outer":    struct{ Object OwnedObject }{obj},
	})
	if err != nil {
		t.Fatal(err)
	}
	surfaces := map[string]string{
		"object %v":     fmt.Sprintf("%v", obj),
		"object %+v":    fmt.Sprintf("%+v", obj),
		"object %#v":    fmt.Sprintf("%#v", &obj),
		"object %s":     obj.String(),
		"object %q":     fmt.Sprintf("%q", obj),
		"object slice":  fmt.Sprintf("%v", []OwnedObject{obj}),
		"object map":    fmt.Sprintf("%v", map[string]OwnedObject{"o": obj}),
		"finding %v":    fmt.Sprintf("%v", finding),
		"finding %+v":   fmt.Sprintf("%+v", finding),
		"finding %#v":   fmt.Sprintf("%#v", &finding),
		"finding %s":    finding.String(),
		"finding %q":    fmt.Sprintf("%q", finding),
		"finding slice": fmt.Sprintf("%v", []Finding{finding}),
		"object json":   string(jsonObj),
		"finding json":  string(jsonFinding),
		"nested json":   string(jsonNested),
		"map-key json":  string(jsonKeyed),
		"slog text":     logBuf.String(),
		"slog json":     jsonLogBuf.String(),
	}
	for name, s := range surfaces {
		if strings.Contains(s, marker) || strings.Contains(s, hexBody) {
			t.Errorf("%s leaks raw marker: %s", name, s)
		}
		if !strings.Contains(s, hash) {
			t.Errorf("%s = %s, want marker hash %s", name, s, hash)
		}
	}
	// JSON names the hash as a hash, never as the marker.
	for name, raw := range map[string][]byte{
		"object": jsonObj, "finding": jsonFinding,
	} {
		if !strings.Contains(string(raw), `"marker_sha256":"`+hash+`"`) {
			t.Errorf("%s JSON = %s, want marker_sha256 hash field", name, raw)
		}
		if strings.Contains(string(raw), "CanaryMarker") ||
			strings.Contains(string(raw), "canary_marker") {
			t.Errorf("%s JSON still names a raw marker field: %s", name, raw)
		}
	}
	// Storage/oracle access is unchanged.
	if obj.CanaryMarker != marker || !obj.HasCanary() ||
		finding.CanaryMarker != marker {
		t.Errorf("raw marker storage changed: %+v / %+v",
			obj.CanaryMarker, finding.CanaryMarker)
	}
	// Legacy JSON carrying the raw marker still loads
	// into the field for the oracle; only rendering is
	// hash-only, and re-rendering the loaded value
	// leaks nothing.
	var loaded OwnedObject
	legacy := `{"ObjectID":"7","OwnerLabel":"alice",` +
		`"SourceEndpoint":"/api/notes/7","CanaryMarker":"` + marker + `"}`
	if err := json.Unmarshal([]byte(legacy), &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.CanaryMarker != marker {
		t.Errorf("legacy JSON marker = %q, want raw marker loaded",
			loaded.CanaryMarker)
	}
	if s := fmt.Sprintf("%v", loaded); strings.Contains(s, marker) ||
		!strings.Contains(s, hash) {
		t.Errorf("loaded object rendering = %s, want hash-only", s)
	}
}

func TestWave19CEmptyMarkerInventsNoHash(t *testing.T) {
	emptyHash := wave19cHash("")
	obj := OwnedObject{ObjectID: "42", OwnerLabel: "alice",
		SourceEndpoint: "/api/notes/42"}
	finding := Finding{Title: "BOLA", OwnerLabel: "alice",
		AccessedAs: "bob", Endpoint: "/api/notes/42",
		Reproductions: 1}
	for name, s := range map[string]string{
		"object %v":  fmt.Sprintf("%v", obj),
		"finding %v": fmt.Sprintf("%v", finding),
	} {
		if strings.Contains(s, emptyHash) {
			t.Errorf("%s invents a marker hash: %s", name, s)
		}
		if !strings.Contains(s, "42") && name == "object %v" {
			t.Errorf("%s lost the object id: %s", name, s)
		}
	}
	for name, v := range map[string]any{"object": obj, "finding": finding} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "marker_sha256") ||
			strings.Contains(string(raw), emptyHash) {
			t.Errorf("%s JSON = %s, want no marker hash", name, raw)
		}
	}
	// Ordinary fields survive JSON rendering.
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["object_id"] != "42" || decoded["owner_label"] != "alice" ||
		decoded["source_endpoint"] != "/api/notes/42" {
		t.Errorf("object JSON lost ordinary fields: %s", raw)
	}
	raw, err = json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	decoded = nil
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["title"] != "BOLA" || decoded["accessed_as"] != "bob" ||
		decoded["reproductions"] != float64(1) {
		t.Errorf("finding JSON lost ordinary fields: %s", raw)
	}
}

// A marker smuggled into another field in a transformed
// spelling is the same recoverable secret: case,
// separators, grouped hex, percent/entity/escape
// encodings and letterforms must all mask to the one
// canonical hash, in fmt and JSON alike. This applies
// even when the struct's own CanaryMarker is empty or a
// different marker.
func TestWave19CSmuggledMarkerSpellingsMasked(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	marker := "b0la-canary-" + hexBody
	want := "canary-sha256:" + wave19cHash(marker)
	spellings := []string{
		marker,
		"B0LA-CANARY-" + strings.ToUpper(hexBody),
		"b0la_canary_" + hexBody,
		"b0la, canary, " + hexBody,
		"b0la-\ncanary-\n" + hexBody,
		"b0la\u00a0canary\u00a0" + hexBody,
		"b0la-canary-0123 4567 89ab cdef 0123 4567 89ab cdef",
		"b0la%2dcanary%2d" + hexBody,
		"b0la%252dcanary%252d" + hexBody,
		"b0la&#45;canary&#x2d;" + hexBody,
		"b0la&hyphen;canary&hyphen;" + hexBody,
		"b0la&#37;2dcanary&#37;2d" + hexBody,
		`b0la\u002dcanary\u002d` + hexBody,
		`b0la\x2dcanary\x2d` + hexBody,
		`b0la\055canary\055` + hexBody,
		`b0la\ncanary\n` + hexBody,
		"ｂ０ｌａ-ｃａｎａｒｙ-" + hexBody,                                 // fullwidth
		"%ef%bd%82%ef%bc%90%ef%bd%8c%ef%bd%81-canary-" + hexBody, // %-UTF-8 fullwidth b0la
		"b0la-c\u0430nary-" + hexBody,                            // Cyrillic а
		"b\u200b0la-canary-" + hexBody,                           // zero-width split
		"b\u03010la-canary-" + hexBody,                           // combining mark
		"𝐛𝟎𝐥𝐚-𝐜𝐚𝐧𝐚𝐫𝐲-" + hexBody,                                 // mathematical bold
		"ⓑ⓪ⓛⓐ-ⓒⓐⓝⓐⓡⓨ-" + hexBody,                                 // circled
		"ʙ0ʟᴀ-ᴄᴀɴᴀʀʏ-" + hexBody,                                 // small caps
	}
	for _, spelling := range spellings {
		obj := OwnedObject{ObjectID: "note/" + spelling,
			OwnerLabel: "alice"}
		finding := Finding{Title: "leak " + spelling,
			OwnerLabel: "alice", AccessedAs: "bob"}
		rawObj, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		rawFinding, err := json.Marshal(finding)
		if err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string]string{
			"object %v":    fmt.Sprintf("%v", obj),
			"object json":  string(rawObj),
			"finding %v":   fmt.Sprintf("%v", finding),
			"finding json": string(rawFinding),
		} {
			if !strings.Contains(s, want) {
				t.Errorf("%s with spelling %q = %s, want hash form %q",
					name, spelling, s, want)
			}
			if strings.Contains(s, hexBody) {
				t.Errorf("%s with spelling %q leaks hex body: %s",
					name, spelling, s)
			}
		}
	}
}

// A non-canonical marker (operator-chosen, as the
// ownership tests use) is still proof material: its
// hash renders, and verbatim or case-variant copies in
// other fields mask to the same hash form.
func TestWave19CNonCanonicalMarkerHashOnly(t *testing.T) {
	marker := "CANARY-XYZ-99"
	hash := wave19cHash(marker)
	obj := OwnedObject{ObjectID: "7", OwnerLabel: marker,
		SourceEndpoint: "/api/notes/canary-xyz-99",
		CanaryMarker:   marker}
	raw, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{
		"%v": fmt.Sprintf("%v", obj), "json": string(raw),
	} {
		if strings.Contains(strings.ToLower(s), strings.ToLower(marker)) {
			t.Errorf("object %s leaks marker: %s", name, s)
		}
		if !strings.Contains(s, hash) {
			t.Errorf("object %s = %s, want hash %s", name, s, hash)
		}
	}
}

// Benign text must not be mangled: the word canary, a
// near-miss hex body, the hash form itself, and ordinary
// unicode labels render unchanged.
func TestWave19CBenignFieldsUnchanged(t *testing.T) {
	hexBody := "0123456789abcdef" + "0123456789abcdef"
	hashForm := "canary-sha256:" + wave19cHash("b0la-canary-"+hexBody)
	for _, field := range []string{
		"b0la canary discussion, no marker here",
		"b0la canary notes: id " + hexBody,
		"b0la-canary-" + strings.Repeat("a", 31) + ", then words",
		hashForm,
		"alice-\u00fc\u4e2d\u6587",
		"/api/notes/42?sort=created_at",
	} {
		obj := OwnedObject{ObjectID: field, OwnerLabel: "alice"}
		raw, err := json.Marshal(obj)
		if err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			ObjectID string `json:"object_id"`
		}
		if err := json.Unmarshal(raw, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded.ObjectID != field {
			t.Errorf("benign field %q mangled to %q", field, decoded.ObjectID)
		}
	}
}

// A label or title carrying controls or field syntax
// cannot forge a log line or a second field.
func TestWave19CLabelCannotForgeLogLine(t *testing.T) {
	obj := OwnedObject{ObjectID: "1",
		OwnerLabel: "alice\nFAKE LOG LINE, MarkerHash:\"x\""}
	s := obj.String()
	if strings.Contains(s, "\n") {
		t.Errorf("object String injects a log line: %q", s)
	}
	finding := Finding{Title: "t\r\nFAKE", OwnerLabel: "alice",
		AccessedAs: "bob", Endpoint: "/api/x"}
	if s := finding.String(); strings.ContainsAny(s, "\r\n") {
		t.Errorf("finding String injects a log line: %q", s)
	}
}
