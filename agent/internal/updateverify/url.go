package updateverify

import (
	"net/url"
	"strconv"
	"strings"
)

// URL rules (amendment G). Artefact URLs travel inside the
// signed manifest; the configured base URL travels in local
// configuration the server cannot modify. Neither may ever be
// an absolute or escaping reference: a compromised courier can
// offer bytes, never a destination.

// ValidArtefactURL reports whether s is an acceptable manifest
// artefact relative reference: a plain relative path with no
// scheme, no authority, no leading slash, no query or
// fragment, no backslash, no empty, dot or dot-dot segments,
// and no percent-encoded separators or dots.
func ValidArtefactURL(s string) bool {
	if s == "" || len(s) > 2048 {
		return false
	}
	if strings.ContainsAny(s, "\\?# \t\r\n") {
		return false
	}
	if strings.HasPrefix(s, "/") {
		return false
	}
	if strings.Contains(s, "://") {
		return false
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		if hasEncodedSeparator(seg) {
			return false
		}
	}
	return true
}

func hasEncodedSeparator(seg string) bool {
	lower := strings.ToLower(seg)
	for _, bad := range []string{"%2f", "%5c", "%2e"} {
		if strings.Contains(lower, bad) {
			return true
		}
	}
	return false
}

// ValidBaseURL reports whether s satisfies the amendment G
// base-URL validator: https only, host required, optional
// port, optional path prefix with no trailing slash, no
// userinfo, query or fragment, at most 2048 bytes, path
// segments free of dot, dot-dot, empty, backslash and
// percent-encoded separators.
func ValidBaseURL(s string) bool {
	if s == "" || len(s) > 2048 {
		return false
	}
	if strings.ContainsAny(s, "\\?# \t\r\n") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if u.Port() != "" {
		port, perr := strconv.Atoi(u.Port())
		if perr != nil || port < 1 || port > 65535 {
			return false
		}
	}
	path := u.Path
	if path != "" {
		if strings.HasSuffix(path, "/") {
			return false
		}
		for _, seg := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
			if seg == "" || seg == "." || seg == ".." {
				return false
			}
			if hasEncodedSeparator(seg) {
				return false
			}
		}
	}
	// Re-serialisation must round-trip exactly: any spelling
	// the parser normalised away is suspicious.
	if u.String() != s {
		return false
	}
	return true
}

// BasePathPrefix returns the path prefix of a validated base
// URL ("" or "/a/b"), for redirect-under-prefix checks.
func BasePathPrefix(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Path
}

// JoinUnderBase joins a validated artefact relative reference
// under a base path prefix and reports whether the result
// stays under it. Pure string logic over slash paths.
func JoinUnderBase(basePath, rel string) (string, bool) {
	if !ValidArtefactURL(rel) {
		return "", false
	}
	joined := strings.TrimSuffix(basePath, "/") + "/" + rel
	prefix := strings.TrimSuffix(basePath, "/") + "/"
	if basePath == "" {
		prefix = "/"
	}
	if !strings.HasPrefix(joined, prefix) {
		return "", false
	}
	return joined, true
}
