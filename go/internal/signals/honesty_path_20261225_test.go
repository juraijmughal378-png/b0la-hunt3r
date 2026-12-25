package signals

import "testing"

// A sensitive label naming a route keeps the route:
// "password-reset /quay/reset" is evidence, while a
// token-shaped path segment still redacts.
func TestHonestyPathValueKept(t *testing.T) {
	if got := cleanSignalField("GET password-reset /quay/reset @127.0.0.1:4200"); got != "GET password-reset /quay/reset @127.0.0.1:4200" {
		t.Fatalf("route redacted: %q", got)
	}
	if got := cleanSignalField("password: hunter2x9"); got == "password: hunter2x9" {
		t.Fatalf("secret kept: %q", got)
	}
}
