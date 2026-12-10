package calibrate

import "testing"

func TestParseRejectsMalformedFiles(t *testing.T) {
	truth := []string{
		`{`,
		`{"schema_version":1,"cases":[],"extra":1}`,
		`{"schema_version":1,"cases":[]} {"trailing":true}`,
		`{"schema_version":99,"cases":[]}`,
		`{"schema_version":1}`,
		`{"schema_version":1,"cases":null}`,
	}
	for _, data := range truth {
		if _, err := ParseTruth([]byte(data)); err == nil {
			t.Errorf("ParseTruth(%s) expected error", data)
		}
	}
	signals := []string{
		`{`,
		`{"schema_version":1,"signals":[],"extra":1}`,
		`{"schema_version":99,"signals":[]}`,
		`{"schema_version":1}`,
	}
	for _, data := range signals {
		if _, err := ParseSignals([]byte(data)); err == nil {
			t.Errorf("ParseSignals(%s) expected error", data)
		}
	}
	if cases, err := ParseTruth([]byte(`{"schema_version":1,"cases":[]}`)); err != nil || len(cases) != 0 {
		t.Fatalf("empty truth = %v %v", cases, err)
	}
}
