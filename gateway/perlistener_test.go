package gateway_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/bitcomplete/tsjwt/gateway"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwapi "sigs.k8s.io/gateway-api/apis/v1"
)

// allowedRoutes must be evaluated per matching listener, not per Gateway. On a
// Gateway with an open listener (From=All) and a strict one (From=Same) that own
// different hostnames, a route from another namespace is admitted only by the
// open listener and so may serve only the open listener's hostname — it must not
// borrow the strict listener's hostname.
//
// Regression for adversarial finding B (per-listener allowedRoutes).
func TestAllowedRoutesEvaluatedPerListener(t *testing.T) {
	t.Parallel()
	all := gwapi.NamespacesFromAll
	same := gwapi.NamespacesFromSame
	g := &gwapi.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "edge", Namespace: "infra"}}
	g.Spec.Listeners = []gwapi.Listener{
		{
			Name: "open", Port: 443, Protocol: gwapi.HTTPSProtocolType,
			Hostname:      ptr(gwapi.Hostname("open.example")),
			AllowedRoutes: &gwapi.AllowedRoutes{Namespaces: &gwapi.RouteNamespaces{From: &all}},
		},
		{
			Name: "strict", Port: 443, Protocol: gwapi.HTTPSProtocolType,
			Hostname:      ptr(gwapi.Hostname("strict.example")),
			AllowedRoutes: &gwapi.AllowedRoutes{Namespaces: &gwapi.RouteNamespaces{From: &same}},
		},
	}

	// A foreign-namespace route may attach (the open listener is From=All), but
	// requesting the strict listener's hostname must not be served.
	foreignStrict := route("gstrict", "other", "edge", []string{"strict.example"}, rule("guest-svc", 80, "/"))
	foreignStrict.Spec.ParentRefs[0].Namespace = ptr(gwapi.Namespace("infra"))
	foreignOpen := route("gopen", "other", "edge", []string{"open.example"}, rule("guest-svc", 80, "/"))
	foreignOpen.Spec.ParentRefs[0].Namespace = ptr(gwapi.Namespace("infra"))
	localStrict := route("lstrict", "infra", "edge", []string{"strict.example"}, rule("app-svc", 80, "/"))

	svcs := []corev1.Service{svc("guest-svc", "other", 80), svc("app-svc", "infra", 80)}
	got, _ := gateway.Translate(g, []gwapi.HTTPRoute{foreignStrict, foreignOpen, localStrict}, svcs)

	var openServed, localServed bool
	for _, r := range got {
		switch {
		case strings.HasPrefix(r.Name, "other/gstrict"):
			t.Errorf("foreign-namespace route served strict.example, which only a From=Same listener owns: %s", r.Name)
		case strings.HasPrefix(r.Name, "other/gopen"):
			openServed = true
		case strings.HasPrefix(r.Name, "infra/lstrict"):
			localServed = true
		}
	}
	if !openServed {
		t.Error("foreign route on the From=All listener's hostname should be served")
	}
	if !localServed {
		t.Error("same-namespace route on the From=Same listener's hostname should be served")
	}
}

// TestMixedListenerHostnamePolicy checks the route table emitted for a shared
// Gateway. Named listeners may reserve hostnames even if another listener
// admits a broader hostname pattern.
func TestMixedListenerHostnamePolicy(t *testing.T) {
	t.Parallel()
	all := gwapi.NamespacesFromAll
	same := gwapi.NamespacesFromSame
	for _, tc := range []struct {
		name           string
		openHostname   *gwapi.Hostname
		strictHostname string
		routeHostnames []string
		wantHostnames  []string
	}{
		{
			name:           "named public route on catch-all",
			strictHostname: "internal.example",
			routeHostnames: []string{"public.example", "internal.example"},
			wantHostnames:  []string{"public.example"},
		},
		{
			name:           "public wildcard disjoint from reserved hostname",
			openHostname:   ptr(gwapi.Hostname("*.example")),
			strictHostname: "internal.example",
			routeHostnames: []string{"*.public.example"},
			wantHostnames:  []string{"*.public.example"},
		},
		{
			name:           "unconstrained route needs a hostname on a mixed catch-all",
			strictHostname: "internal.example",
		},
		{
			name:           "narrow the wildcard to representable hostnames",
			openHostname:   ptr(gwapi.Hostname("*.example")),
			strictHostname: "*.internal.example",
			routeHostnames: []string{"*.example", "public.example"},
			wantHostnames:  []string{"public.example"},
		},
		{
			name:           "more specific public listener can select its own name",
			openHostname:   ptr(gwapi.Hostname("public.internal.example")),
			strictHostname: "*.internal.example",
			wantHostnames:  []string{"public.internal.example"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := gw("edge", "infra")
			g.Spec.Listeners[0].Hostname = tc.openHostname
			g.Spec.Listeners[0].AllowedRoutes = &gwapi.AllowedRoutes{Namespaces: &gwapi.RouteNamespaces{From: &all}}
			g.Spec.Listeners = append(g.Spec.Listeners, gwapi.Listener{
				Name: "strict", Port: 443, Protocol: gwapi.HTTPSProtocolType,
				Hostname:      ptr(gwapi.Hostname(tc.strictHostname)),
				AllowedRoutes: &gwapi.AllowedRoutes{Namespaces: &gwapi.RouteNamespaces{From: &same}},
			})
			app := route("app", "apps", "edge", tc.routeHostnames, rule("app-svc", 80))
			app.Spec.ParentRefs[0].Namespace = ptr(gwapi.Namespace("infra"))
			got, errs := gateway.Translate(g, []gwapi.HTTPRoute{app}, []corev1.Service{svc("app-svc", "apps", 80)})
			if len(tc.wantHostnames) == 0 {
				if len(got) != 0 || len(errs) != 1 || errs[0].Reason != gwapi.RouteReasonNoMatchingListenerHostname {
					t.Fatalf("expected a hostname rejection, got routes %v, errors %v", got, errs)
				}
				return
			}
			if len(errs) != 0 || len(got) != 1 || !slices.Equal(got[0].Hostnames, tc.wantHostnames) {
				t.Fatalf("got routes %v, errors %v, want hostnames %v", got, errs, tc.wantHostnames)
			}
		})
	}
}
