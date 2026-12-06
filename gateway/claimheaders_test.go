package gateway_test

import (
	"strings"
	"testing"

	"github.com/bitcomplete/tsjwt/gateway"
	corev1 "k8s.io/api/core/v1"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

func TestClaimHeaderMigrationPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, ns, mapping, allowed, header, wantError string
	}{
		{name: "local migration", ns: "infra", mapping: "X-Legacy-Identity=email", header: "X-Legacy-Identity"},
		{name: "approved external migration", ns: "apps", mapping: "x-legacy-identity=email", allowed: "X-LEGACY-IDENTITY, X-Other", header: "X-Legacy-Identity"},
		{name: "external migration needs approval", ns: "apps", mapping: "X-Legacy-Identity=email", allowed: "X-Other", wantError: gateway.AllowedClaimHeadersAnnotation},
		{name: "external route without claim headers", ns: "apps"},
		{name: "reserved header not configurable", ns: "infra", mapping: "Cookie=email", wantError: "reserved"},
		{name: "invalid field name", ns: "infra", mapping: "X Legacy Identity=email", wantError: "valid HTTP field name"},
		{name: "duplicate field name", ns: "infra", mapping: "X-User=email,x-user=sub", wantError: "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gw("edge", "infra", "app.ts.net")
			all := gwapi.NamespacesFromAll
			g.Spec.Listeners[0].AllowedRoutes = &gwapi.AllowedRoutes{Namespaces: &gwapi.RouteNamespaces{From: &all}}
			g.Annotations = map[string]string{gateway.AllowedClaimHeadersAnnotation: tc.allowed}
			app := route("app", tc.ns, "edge", []string{"app.ts.net"}, rule("app-svc", 80, "/"))
			app.Spec.ParentRefs[0].Namespace = ptr(gwapi.Namespace("infra"))
			app.Annotations = map[string]string{gateway.ClaimHeadersAnnotation: tc.mapping}
			other := route("other", "infra", "edge", []string{"app.ts.net"}, rule("other-svc", 80, "/other"))
			routes, errs := gateway.Translate(g, []gwapi.HTTPRoute{app, other}, []corev1.Service{
				svc("app-svc", tc.ns, 80), svc("other-svc", "infra", 80),
			})
			want := 2
			if tc.wantError != "" {
				want = 1
				if len(errs) != 1 || errs[0].Reason != gwapi.RouteReasonUnsupportedValue || !strings.Contains(errs[0].Detail, tc.wantError) {
					t.Fatalf("want UnsupportedValue with %q, got %v", tc.wantError, errs)
				}
			} else if len(errs) != 0 {
				t.Fatalf("unexpected errors: %v", errs)
			}
			if len(routes) != want {
				t.Fatalf("got %d routes, want %d", len(routes), want)
			}
			for _, r := range routes {
				if tc.header != "" && strings.Contains(r.Name, "/app#") {
					if r.ClaimHeaders[tc.header] != "email" {
						t.Errorf("approved migration mapping lost: %v", r.ClaimHeaders)
					}
				} else if len(r.ClaimHeaders) != 0 {
					t.Errorf("unexpected claim header mapping on %s: %v", r.Name, r.ClaimHeaders)
				}
			}
		})
	}
}
