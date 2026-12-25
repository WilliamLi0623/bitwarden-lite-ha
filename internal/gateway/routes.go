package gateway

import (
	"net/http"
	"path"
	"regexp"
	"strings"
)

// Class says how a request is handled. The zero value denies it.
type Class int

const (
	Deny  Class = iota
	Read        // must not change the vault; waits for any write in progress
	Write       // response is withheld until its snapshot is published
	Free        // never touches the vault, so it neither waits for writes nor delays them
)

type route struct {
	method, pattern string // "*" matches one GUID, "@" one host name
	class           Class
}

// routes is the v1 allowlist for bitwarden/server v2026.11.3. Anything under a
// service prefix that is not listed is denied, whatever its method.
var routes = []route{
	{"POST", "/identity/accounts/prelogin", Read},
	{"POST", "/identity/accounts/prelogin/password", Read},
	{"GET", "/identity/.well-known/openid-configuration", Read},
	{"POST", "/identity/connect/token", Write}, // sign-in and refresh both write grants

	{"GET", "/api/alive", Read},
	{"GET", "/api/config", Read},
	{"GET", "/api/sync", Read},
	{"GET", "/api/accounts/profile", Read},
	{"GET", "/api/accounts/revision-date", Read},
	{"GET", "/api/auth-requests/pending", Read},
	{"GET", "/api/devices/knowndevice", Read},
	{"GET", "/api/settings/domains", Read},
	{"GET", "/api/ciphers/*", Read},
	{"GET", "/api/ciphers/*/details", Read},

	// Clients report a missing key ID right after sign-in; the CLI fails without it.
	{"POST", "/api/accounts/key-management/user-key-id", Write},
	{"POST", "/api/accounts/password", Write},

	// Two-step login with an authenticator app. Other methods need outside
	// services. The two lookups verify the password, so treat them as writes:
	// if nothing changed, nothing is published.
	{"GET", "/api/two-factor", Read},
	{"POST", "/api/two-factor/get-authenticator", Write},
	{"POST", "/api/two-factor/get-recover", Write},
	{"PUT", "/api/two-factor/authenticator", Write},
	{"DELETE", "/api/two-factor/authenticator", Write},

	{"GET", "/api/folders", Read},
	{"GET", "/api/folders/*", Read},
	{"POST", "/api/folders", Write},
	{"PUT", "/api/folders/*", Write},
	{"POST", "/api/folders/*", Write},
	{"DELETE", "/api/folders/*", Write},
	{"POST", "/api/folders/*/delete", Write},

	// Icons come from an in-memory cache or the site itself, which can be slow.
	{"GET", "/icons/@/icon.png", Free},

	{"POST", "/api/ciphers", Write},
	{"PUT", "/api/ciphers/*", Write},
	{"POST", "/api/ciphers/*", Write},
	{"PUT", "/api/ciphers/*/partial", Write},
	{"PUT", "/api/ciphers/*/delete", Write},
	{"PUT", "/api/ciphers/*/restore", Write},
	{"DELETE", "/api/ciphers/*", Write},
	{"POST", "/api/ciphers/*/delete", Write},
}

// Matching only GUIDs keeps bulk actions such as "/api/ciphers/purge" out, along
// with any that upstream adds later.
var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

var hostname = regexp.MustCompile(`^[0-9A-Za-z-]{1,63}(\.[0-9A-Za-z-]{1,63})+$`)

// services are prefixes nginx forwards to an application instead of a file.
var services = map[string]bool{
	"admin": true, "api": true, "attachments": true, "events": true, "icons": true,
	"identity": true, "notifications": true, "scim": true, "sso": true,
}

// Classify matches the path exactly as the client sent it, so encoded or
// unclean paths that Lite might interpret differently are refused.
func Classify(r *http.Request) (Class, string) {
	p := r.URL.EscapedPath()
	trimmed := p
	if len(p) > 1 {
		trimmed = strings.TrimSuffix(p, "/")
	}
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, `%\;`) || path.Clean(p) != trimmed ||
		r.Header.Get("Upgrade") != "" || overridesMethod(r) {
		return Deny, "unsafe"
	}
	segments := strings.Split(p[1:], "/")
	if services[strings.ToLower(segments[0])] {
		for _, candidate := range routes {
			if candidate.method == r.Method && matches(candidate.pattern, segments) {
				return candidate.class, candidate.pattern
			}
		}
		return Deny, "unlisted"
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return Free, "static"
	}
	return Deny, "unlisted"
}

func overridesMethod(r *http.Request) bool {
	return r.Header.Get("X-Http-Method-Override") != "" || r.Header.Get("X-Http-Method") != "" ||
		r.Header.Get("X-Method-Override") != ""
}

func matches(pattern string, segments []string) bool {
	want := strings.Split(pattern[1:], "/")
	if len(want) != len(segments) {
		return false
	}
	for i := range want {
		ok := want[i] == segments[i]
		switch want[i] {
		case "*":
			ok = guid.MatchString(segments[i])
		case "@":
			ok = hostname.MatchString(segments[i])
		}
		if !ok {
			return false
		}
	}
	return true
}
