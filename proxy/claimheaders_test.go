package proxy_test

import (
	"testing"

	"github.com/bitcomplete/tsjwt/proxy"
)

func TestClaimHeaderNamesForConfiguredRoutes(t *testing.T) {
	t.Parallel()
	upstream := mustURL(t, "http://backend.test")
	r := proxy.Route{
		Name: "migration", Upstream: upstream, Audience: "backend",
		ClaimHeaders: map[string]string{"X-Legacy-Identity": "email"},
	}
	router, err := proxy.NewRouter(r)
	if err != nil {
		t.Fatalf("valid migration route: %v", err)
	}
	if _, err := proxy.New(proxy.Config{Router: router, Signer: dynamicSigner(t), Header: "X-Signed-Identity"}); err != nil {
		t.Fatalf("distinct custom assertion header: %v", err)
	}
	if _, err := proxy.New(proxy.Config{Router: router, Signer: dynamicSigner(t), Header: "x-legacy-identity"}); err == nil {
		t.Fatal("the assertion header must be distinct from every claim header")
	}
	for _, name := range []string{"Authorization", "Content-Type", "X-Forwarded-Host", "X-Tailnet-JWT-Assertion", "Not a name"} {
		r.ClaimHeaders = map[string]string{name: "email"}
		if _, err := proxy.NewRouter(r); err == nil {
			t.Errorf("%q must not be configurable as a claim header", name)
		}
	}
}
