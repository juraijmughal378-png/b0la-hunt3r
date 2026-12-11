package models

import "testing"

// The Python suite has no dedicated models test module; the models
// are exercised through every other module's tests. These tests pin
// the Go structs' zero-value semantics where they stand in for
// Python's None defaults.

func TestCanaryMarkerPresence(t *testing.T) {
	if (OwnedObject{ObjectID: "1"}).HasCanary() {
		t.Fatal("object without a marker reported HasCanary")
	}
	if !(OwnedObject{ObjectID: "1", CanaryMarker: "mark"}).HasCanary() {
		t.Fatal("object with a marker did not report HasCanary")
	}
}

func TestExposureFindingDeclaredTriState(t *testing.T) {
	// Python: declared is True / False / None. Go: *bool.
	yes, no := true, false
	fy := ExposureFinding{Declared: &yes}
	if fy.Declared == nil || !*fy.Declared {
		t.Fatal("declared=true not preserved")
	}
	f := ExposureFinding{Declared: &no}
	if f.Declared == nil || *f.Declared {
		t.Fatal("declared=false not preserved")
	}
	if (ExposureFinding{}).Declared != nil {
		t.Fatal("declared zero value must be nil (Python None)")
	}
	if (ExposureFinding{}).Occurrences != 0 {
		t.Fatal("occurrences zero value must be 0; Python default is 1 and callers set it explicitly")
	}
}

func TestDefaultsMirrorDataclasses(t *testing.T) {
	id := Identity{Label: "alice"}
	if id.AuthHeaders != nil || id.Cookies != nil {
		t.Fatal("identity maps must start nil (empty), as with Python default_factory=dict")
	}
	if (Finding{}).Reproductions != 0 {
		t.Fatal("finding reproductions must default to 0")
	}
	if (ObjectRef{}).CoreProjection != nil {
		t.Fatal("core projection must default to nil (Python None)")
	}
}

// TestHeaderLookupPresenceAndValue pins the wave-5 header
// contract: presence is case-insensitive, a present but
// redacted (non-allowlisted) header reports no value, a
// not-present record matches nothing, and nil headers
// (capture not opted into) match nothing.
func TestHeaderLookupPresenceAndValue(t *testing.T) {
	headers := []HeaderRecord{
		{Name: "cache-control", Present: true, Value: "public"},
		{Name: "authorization", Present: true},
		{Name: "x-frame-options", Present: false, Value: "DENY"},
	}
	if !HasHeader(headers, "Cache-Control") {
		t.Fatal("present header not found case-insensitively")
	}
	if !HasHeader(headers, "AUTHORIZATION") {
		t.Fatal("present redacted header not found")
	}
	if HasHeader(headers, "x-frame-options") {
		t.Fatal("not-present record reported as present")
	}
	if HasHeader(headers, "cache-contro") || HasHeader(nil, "cache-control") {
		t.Fatal("absent header reported as present")
	}
	if value, ok := HeaderValue(headers, "CACHE-CONTROL"); !ok || value != "public" {
		t.Fatalf("allowlisted value = %q, %v; want public, true", value, ok)
	}
	if value, ok := HeaderValue(headers, "authorization"); ok || value != "" {
		t.Fatalf("redacted header value = %q, %v; want empty, false", value, ok)
	}
	if _, ok := HeaderValue(headers, "x-frame-options"); ok {
		t.Fatal("not-present record reported a value")
	}
	if _, ok := HeaderValue(nil, "cache-control"); ok {
		t.Fatal("nil headers reported a value")
	}
}
