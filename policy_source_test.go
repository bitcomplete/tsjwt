package tsjwt

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	initialPolicy = `{"tenants":[{"id":"acme","groups":{"group:eng":"editor","group:support":"viewer"}}]}`
	updatedPolicy = `{"tenants":[{"id":"acme","groups":{"group:support":"viewer"}}]}`
)

func replacePolicy(t *testing.T, path, body string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

func policyHasRole(t *testing.T, p TenantResolver, group, role string) bool {
	t.Helper()
	grant, err := p.Resolve(Identity{Groups: []string{group}})
	if err != nil {
		t.Fatal(err)
	}
	tenant, ok := grant.Tenant("acme")
	return ok && tenant.HasRole(role)
}

func TestPolicySourceLoadsAndRefreshesSnapshots(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenants.json")
	if _, err := NewPolicySource(path); err == nil {
		t.Fatal("missing initial policy should fail to load")
	}
	replacePolicy(t, path, initialPolicy)
	p, err := NewPolicySource(path)
	if err != nil {
		t.Fatal(err)
	}
	if !policyHasRole(t, p, "group:eng", "editor") {
		t.Fatal("initial snapshot does not grant the configured role")
	}

	// An invalid or unreadable replacement must not partly update the mapping.
	for _, invalid := range []string{
		`{"tenants":[{"id":"acme","groups":{}}`,
		initialPolicy + ` {}`,
		`{"tenants":[{"id":"acme","groups":{"group:eng":""}}]}`,
		`{"tenants":[{"id":"acme"},{"id":"acme"}]}`,
	} {
		replacePolicy(t, path, invalid)
		if err := p.refresh(); err == nil || p.LastError() == nil {
			t.Fatal("invalid policy must be reported")
		}
		if !policyHasRole(t, p, "group:eng", "editor") {
			t.Fatal("invalid replacement changed the live mapping")
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := p.refresh(); err == nil || p.LastError() == nil {
		t.Fatal("missing policy must be reported")
	}

	replacePolicy(t, path, initialPolicy)
	if err := p.refresh(); err != nil || p.LastError() != nil {
		t.Fatalf("restoring identical valid content should clear stale status: refresh = %v, status = %v", err, p.LastError())
	}

	replacePolicy(t, path, updatedPolicy)
	if !policyHasRole(t, p, "group:eng", "editor") {
		t.Fatal("resolver must not read the file on the request path")
	}
	if err := p.refresh(); err != nil {
		t.Fatal(err)
	}
	if policyHasRole(t, p, "group:eng", "editor") {
		t.Fatal("new snapshot still grants the removed role")
	}
	if !policyHasRole(t, p, "group:support", "viewer") {
		t.Fatal("new snapshot lost an unchanged role")
	}
}

func TestPolicySourceRunPollsAndStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tenants.json")
	replacePolicy(t, path, initialPolicy)
	p, err := NewPolicySource(path)
	if err != nil {
		t.Fatal(err)
	}
	// Observe a failed refresh first, so the valid update must be picked up
	// on a later tick, not by Run's initial read.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.run(ctx, 5*time.Millisecond)
	}()
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	for p.LastError() == nil {
		select {
		case <-timer.C:
			t.Fatal("poller did not report the missing policy")
		case <-ticker.C:
		}
	}
	replacePolicy(t, path, updatedPolicy)
	for policyHasRole(t, p, "group:eng", "editor") {
		select {
		case <-timer.C:
			t.Fatal("policy was not refreshed by the poller")
		case <-ticker.C:
		}
	}

	cancel()
	select {
	case <-done:
	case <-timer.C:
		t.Fatal("poller did not stop after cancellation")
	}
}
