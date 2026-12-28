package ssrf

import (
	"net"
	"strconv"
	"strings"
)

// embeddedWildcardIP extracts the IPv4 address a
// wildcard-DNS hostname encodes: the dotted form
// (app.127.0.0.1.nip.io) and the dashed form
// (169-254-169-254.sslip.io) both resolve to the encoded
// address, so the name judges by that address, not as an
// ordinary external hostname (review 2026-12-28). Only
// the known wildcard suffixes count; an address-shaped
// label under any other domain is just a label.
func embeddedWildcardIP(host string) (net.IP, bool) {
	var rest string
	for _, suffix := range []string{".nip.io", ".sslip.io", ".xip.io"} {
		if strings.HasSuffix(host, suffix) {
			rest = strings.TrimSuffix(host, suffix)
			break
		}
	}
	if rest == "" {
		return nil, false
	}
	labels := strings.Split(rest, ".")
	var parts []string
	if len(labels) >= 4 {
		parts = labels[len(labels)-4:]
	}
	if ip, ok := dottedQuad(parts); ok {
		return ip, true
	}
	// Dashed form rides in one label.
	if dashed := strings.Split(labels[len(labels)-1], "-"); len(dashed) == 4 {
		return dottedQuad(dashed)
	}
	return nil, false
}

func dottedQuad(parts []string) (net.IP, bool) {
	if len(parts) != 4 {
		return nil, false
	}
	bytes := make([]byte, 4)
	for i, part := range parts {
		if part == "" || len(part) > 3 {
			return nil, false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return nil, false
			}
		}
		n, err := strconv.Atoi(part)
		if err != nil || n > 255 {
			return nil, false
		}
		bytes[i] = byte(n)
	}
	return net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3]), true
}
