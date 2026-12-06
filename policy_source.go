package tsjwt

import (
	"bytes"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const policyRefreshInterval = 5 * time.Second

// PolicySource resolves identities from a validated snapshot of a local file.
// It never reads the file on a request path. Start Run to refresh the snapshot,
// including for Kubernetes ConfigMap volumes, which may replace the file.
type PolicySource struct {
	path string

	mu    sync.Mutex
	state atomic.Pointer[policySnapshot]
}

type policySnapshot struct {
	body     []byte
	resolver TenantResolver
	err      error
}

// NewPolicySource loads and validates the initial policy. An unreadable or
// invalid initial file is an error; there is no fallback policy at startup.
func NewPolicySource(path string) (*PolicySource, error) {
	s := &PolicySource{path: path}
	if err := s.refresh(); err != nil {
		return nil, err
	}
	return s, nil
}

// Resolve implements TenantResolver using one snapshot for the whole grant.
func (s *PolicySource) Resolve(id Identity) (Grant, error) {
	return s.state.Load().resolver.Resolve(id)
}

// LastError reports why the most recent refresh failed, or nil. A failure
// leaves the last valid snapshot in use.
func (s *PolicySource) LastError() error {
	return s.state.Load().err
}

func (s *PolicySource) refresh() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	previous := s.state.Load()
	body, err := readPolicyFile(s.path)
	if err == nil {
		if previous != nil && bytes.Equal(body, previous.body) {
			if previous.err != nil {
				s.state.Store(&policySnapshot{body: body, resolver: previous.resolver})
			}
			return nil
		}
		var resolver TenantResolver
		resolver, err = parsePolicyFile(s.path, body)
		if err == nil {
			s.state.Store(&policySnapshot{body: body, resolver: resolver})
			return nil
		}
	}
	if previous != nil {
		s.state.Store(&policySnapshot{body: previous.body, resolver: previous.resolver, err: err})
	}
	return err
}

// Run refreshes immediately and every five seconds until ctx ends. If the
// file is unreadable or invalid it keeps the current policy, logs that it is
// stale, and retries. Concurrent Resolve calls continue on the last snapshot.
func (s *PolicySource) Run(ctx context.Context) {
	s.run(ctx, policyRefreshInterval)
}

func (s *PolicySource) run(ctx context.Context, interval time.Duration) {
	var lastErr string
	tick := func() {
		if err := s.refresh(); err != nil {
			if message := err.Error(); message != lastErr {
				slog.Error("could not refresh tenant policy; keeping the last valid policy", "err", err)
				lastErr = message
			}
		} else if lastErr != "" {
			slog.Info("tenant policy refresh recovered")
			lastErr = ""
		}
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	tick()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}
