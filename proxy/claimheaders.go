package proxy

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/bitcomplete/tsjwt"
)

// CanonicalClaimHeader returns the canonical HTTP field name for a claim
// mapping. Protocol, credential and forwarding headers are not identity
// migration headers.
func CanonicalClaimHeader(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("claim header name is empty")
	}
	for i := range len(name) {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)) {
			continue
		}
		return "", fmt.Errorf("%q is not a valid HTTP field name", name)
	}
	// Some servers normalize underscores as hyphens. Do not let another
	// spelling evade the restrictions on sensitive field names.
	check := strings.ToLower(strings.ReplaceAll(name, "_", "-"))
	switch check {
	case strings.ToLower(tsjwt.DefaultHeader),
		"authorization", "www-authenticate", "cookie", "set-cookie",
		"host", "connection", "keep-alive", "te", "trailer", "transfer-encoding",
		"upgrade", "proxy-connection", "proxy-authenticate", "proxy-authorization",
		"forwarded", "via", "x-real-ip", "x-tsjwt-tenant", "expect":
		return "", fmt.Errorf("%q is reserved and cannot be a claim header", name)
	}
	if strings.HasPrefix(check, "content-") || strings.HasPrefix(check, "x-forwarded-") {
		return "", fmt.Errorf("%q is reserved and cannot be a claim header", name)
	}
	return http.CanonicalHeaderKey(name), nil
}

// sameFieldName also accounts for the common server normalization of HTTP
// field names on their way to applications.
func sameFieldName(a, b string) bool {
	return strings.EqualFold(strings.ReplaceAll(a, "_", "-"), strings.ReplaceAll(b, "_", "-"))
}
