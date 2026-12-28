package deserial

import "testing"

// Java XMLDecoder documents and .NET DataContract
// "__type" names rebuild types the sender chose.
func TestReview28bXMLDecoderAndDataContractType(t *testing.T) {
	review28Has(t, `<java version="1.8.0" class="java.beans.XMLDecoder"><object class="java.lang.ProcessBuilder"/></java>`, MarkerJavaXMLDecoder)
	review28Has(t, `{"__type":"System.Windows.Data.ObjectDataProvider, PresentationFramework","x":1}`, MarkerJSONTypeName)
	// Benign controls: a plain java element and a bare
	// __type word are not type-reconstruction markers.
	if entries := review28Markers(`<java><object class="Person"/></java>`); len(entries) != 0 {
		t.Fatalf("benign java element: %+v", entries)
	}
	if entries := review28Markers(`{"__type":"Person","name":"alice"}`); len(entries) != 0 {
		t.Fatalf("benign __type: %+v", entries)
	}
}
