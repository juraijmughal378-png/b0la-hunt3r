package canary

import (
	"strings"
	"testing"
)

// Reviewer second pass (extra wave29): marker spellings in
// labels and credential-parameter spellings.
func TestWave29MarkerSpellingsInLabelsRejected(t *testing.T) {
	marker, err := Mint()
	if err != nil {
		t.Fatal(err)
	}
	rest := marker[len(MarkerPrefix):]
	labels := []Canary{
		{Marker: marker, OwnerLabel: "B0LA-CANARY-" + strings.ToUpper(rest)},
		{Marker: marker, OwnerLabel: "alice", SourceEndpoint: "/x/b0la_canary_" + rest},
		{Marker: marker, OwnerLabel: "alice", ObjectID: "b0la%2dcanary%2d" + rest},
		{Marker: marker, OwnerLabel: "alice", ObjectID: "b0la%252dcanary%252d" + rest},
		{Marker: marker, OwnerLabel: "alice", SourceEndpoint: "/x/b0la|canary|" + rest},
		{Marker: marker, OwnerLabel: "alice", SourceEndpoint: "/x/ｂ０ｌａ-ｃａｎａｒｙ-" + rest},
	}
	for i, c := range labels {
		r := NewRegistry()
		if err := r.Register(c); err == nil {
			t.Errorf("case %d: marker spelling stored: %+v", i, r.All())
		} else if strings.Contains(err.Error(), rest) {
			t.Errorf("case %d: error leaked marker body: %v", i, err)
		}
	}
	// Naming the tool, or carrying the marker hash, stays legal.
	r := NewRegistry()
	ok := Canary{Marker: marker, OwnerLabel: "b0la-hunt3r fan",
		ObjectID: "canary-sha256:" + Hash(marker), SourceEndpoint: "/auth/login"}
	if err := r.Register(ok); err != nil {
		t.Errorf("benign label rejected: %v", err)
	}
}

func TestWave29CredentialParamSpellingsRejected(t *testing.T) {
	marker, _ := Mint()
	endpoints := []string{
		"https://h/x?cookie=sessionvalue123",
		"https://h/x?hmac=signaturevalue123",
		"https://h/x?token%3dsecretvalue123",
		"https://h/x&token=secretvalue123",
		"https://h/token=secretvalue123/notes",
		"https://h/x?ｔｏｋｅｎ＝secretvalue123",
		"https://user：pass＠h/x",
	}
	for _, ep := range endpoints {
		r := NewRegistry()
		c := Canary{Marker: marker, OwnerLabel: "alice", SourceEndpoint: ep}
		if err := r.Register(c); err == nil {
			t.Errorf("credential endpoint stored: %q", ep)
		}
	}
	// Benign names and bare path words stay legal.
	for _, ep := range []string{
		"https://h/auth/login?token_count=5&monkey=banana&keyboard=us",
		"https://h/session/notes?page=2",
	} {
		r := NewRegistry()
		c := Canary{Marker: marker, OwnerLabel: "alice", SourceEndpoint: ep}
		if err := r.Register(c); err != nil {
			t.Errorf("benign endpoint %q rejected: %v", ep, err)
		}
	}
}
