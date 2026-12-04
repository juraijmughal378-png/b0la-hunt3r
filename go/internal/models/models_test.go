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
