package apikeyleak

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Review 2026-12-28 second pass: credentials embedded in
// a URL's userinfo (connection strings, basic-auth URLs)
// and Authorization header spellings inside a body. The
// password / token value is hashed via addLabelled like a
// labelled secret, so ownership compares against the same
// value served bare; it is never retained or printed.

var (
	// scheme://user:password@host — the password is the
	// credential. Userinfo without a colon (no password)
	// does not match; an @ in the path cannot match
	// because userinfo stops at the first slash.
	userinfoPasswordRe = regexp.MustCompile(
		`[A-Za-z][A-Za-z0-9+.-]*://[^/\s"'@]*:([^/\s"'@]+)@`)
	authBearerRe = regexp.MustCompile(
		`(?i)authorization["']?\s*[:=]\s*["']?bearer\s+([A-Za-z0-9._\-+/=]{16,})`)
	authBasicRe = regexp.MustCompile(
		`(?i)authorization["']?\s*[:=]\s*["']?basic\s+([A-Za-z0-9+/=]{8,})`)
)

// weakEmbeddedPasswords are documentation / default
// passwords in a connection string, not credentials.
var weakEmbeddedPasswords = map[string]bool{
	"password": true, "password123": true, "secret": true,
	"letmein": true, "admin": true, "default": true,
	"test": true, "postgres": true, "mysql": true,
	"redis": true, "root": true, "user": true,
	"username": true, "pass": true, "passwd": true,
}

func scanEmbeddedCredentials(text string, addLabelled func(string)) {
	lowered := strings.ToLower(text)
	if strings.Contains(text, "://") {
		for _, m := range userinfoPasswordRe.FindAllStringSubmatch(text, -1) {
			password := percentDecodeASCII(m[1])
			if len(password) >= 8 &&
				!weakEmbeddedPasswords[strings.ToLower(password)] {
				addLabelled(password)
			}
		}
	}
	if !strings.Contains(lowered, "authorization") {
		return
	}
	for _, m := range authBearerRe.FindAllStringSubmatch(text, -1) {
		// JWT-shaped bearers are dropped by addLabelled
		// (jwtalg's axis); opaque bearers are credentials.
		addLabelled(strings.TrimRight(m[1], ".,;!"))
	}
	for _, m := range authBasicRe.FindAllStringSubmatch(text, -1) {
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			if raw, err = base64.RawStdEncoding.DecodeString(m[1]); err != nil {
				continue
			}
		}
		_, password, ok := strings.Cut(string(raw), ":")
		if ok && len(password) >= 8 &&
			!weakEmbeddedPasswords[strings.ToLower(password)] {
			addLabelled(password)
		}
	}
}
