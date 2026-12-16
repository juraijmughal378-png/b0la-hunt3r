package oracle

import "testing"

// Live crAPI vehicle-location shape (2026-12-16): bob
// received alice's coordinates and email.
func TestExtractPrivateValuesCrAPI(t *testing.T) {
	body := `{"carId":"8275131e-6628-4154-b1de-0d9700679030","vehicleLocation":{"id":5,"latitude":"37.406769","longitude":"-94.705528"},"fullName":"alice","email":"alice@lab.local"}`
	got := ExtractPrivateValues(body, "http://127.0.0.1:8888/identity/api/v2/vehicle/8275131e-6628-4154-b1de-0d9700679030/location")
	fields := map[string]string{}
	for _, pv := range got {
		fields[pv.Field] = pv.Value
	}
	if fields["email"] != "alice@lab.local" {
		t.Fatalf("email not extracted: %+v", got)
	}
	if fields["latitude"] != "37.406769" || fields["longitude"] != "-94.705528" {
		t.Fatalf("coordinates not extracted: %+v", got)
	}
	if _, ok := fields["carId"]; ok {
		t.Fatalf("carId must not be private (it is in the URL): %+v", got)
	}
}

func TestExtractPrivateValuesGuards(t *testing.T) {
	if got := ExtractPrivateValues("not json"); got != nil {
		t.Fatalf("non-JSON must yield nil, got %+v", got)
	}
	// Short values and non-sensitive fields are ignored.
	got := ExtractPrivateValues(`{"name":"Seat","status":"delivered","email":"a@b.co"}`)
	if len(got) != 0 {
		t.Fatalf("short/non-sensitive values must be ignored: %+v", got)
	}
	// Value reflected from request is excluded.
	got = ExtractPrivateValues(`{"email":"alice@lab.local"}`, "https://x.test/?e=alice@lab.local")
	if len(got) != 0 {
		t.Fatalf("request-reflected value must be excluded: %+v", got)
	}
	// Email shape counts even under an innocuous field name.
	got = ExtractPrivateValues(`{"contact":"alice@lab.local"}`)
	if len(got) != 1 {
		t.Fatalf("email-shaped value must extract: %+v", got)
	}
}
