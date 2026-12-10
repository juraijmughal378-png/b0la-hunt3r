package massassign

import (
	"encoding/json"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
)

func TestValuesEqualNumericShapes(t *testing.T) {
	cases := []struct {
		planted, found any
		want           bool
	}{
		{1, json.Number("1"), true},
		{int64(2), 2.0, true},
		{json.Number("2.50"), 2.5, true},
		{json.Number("bad"), json.Number("bad"), true},
		{json.Number("bad"), json.Number("worse"), false},
		{true, 1, false},
		{1, true, false},
		{"x", "x", true},
		{nil, nil, true},
		{nil, false, false},
	}
	for _, c := range cases {
		if got := ValuesEqual(c.planted, c.found); got != c.want {
			t.Errorf("ValuesEqual(%#v,%#v)=%v want %v", c.planted, c.found, got, c.want)
		}
	}
}

func TestPythonReprShapes(t *testing.T) {
	obj, err := jsonx.Parse([]byte(`{"a":1,"b":[true,null,"it's"]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := pythonRepr(obj), `{'a': 1, 'b': [True, None, 'it\'s']}`; got != want {
		t.Fatalf("pythonRepr=%s want %s", got, want)
	}
	if pythonRepr(false) != "False" || pythonRepr(json.Number("3")) != "3" {
		t.Fatal("scalar repr mismatch")
	}
}

func TestLookupNestedAndDepth(t *testing.T) {
	parsed, err := jsonx.Parse([]byte(`{"data":{"items":[{"role":"admin"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	found, value := lookup(parsed, "role", 0)
	if !found || value != "admin" {
		t.Fatalf("lookup role = %v %v", found, value)
	}
	if found, _ := lookup(parsed, "missing", 0); found {
		t.Fatal("missing field found")
	}
	if found, _ := lookup("scalar", "role", 0); found {
		t.Fatal("scalar lookup found")
	}
	if parseJSONObject(`[1,2]`) != nil || parseJSONObject(`not json`) != nil {
		t.Fatal("non-object bodies must parse to nil")
	}
}
