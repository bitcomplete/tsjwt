package verifier

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/bitcomplete/tsjwt"
	"github.com/bitcomplete/tsjwt/keys"
)

// RemoteKeys fetches a signer's public key set over HTTP and caches it.
//
// It is the normal way a backend gets keys: the signer publishes, the
// backend fetches, and no secret is shared between them.
type RemoteKeys struct {
	// URL is the JWKS endpoint, typically
	// https://<signer>/.well-known/jwks.json. Required.
	URL string

	// Client is the HTTP client. Nil means a client with default transport.
	// Every key set fetch has a 10s deadline, independent of its callers.
	Client *http.Client

	// TTL is how long a fetched set is reused. It must be shorter than
	// the signer's key overlap window, or this cache can still hold a
	// retired key. Default 5 minutes.
	TTL time.Duration

	// MinRefetch bounds how often an unknown kid may trigger a fetch, so
	// that a stream of tokens naming unknown kids cannot be used to force
	// load onto the signer. Default 30 seconds. Failed refreshes instead
	// use a retry delay of at most one second.
	MinRefetch time.Duration

	// MaxStale is an absolute ceiling on how long a cached key set is served
	// while the JWKS endpoint is unreachable. Within TTL a set is served
	// freely; past TTL it is served only until it reaches MaxStale, then
	// refused — so a rotated or revoked key stops being trusted even if the
	// endpoint stays down. It must not exceed the signer's key overlap window.
	// Default 1 hour.
	MaxStale time.Duration

	// Now replaces the time source. For tests.
	Now func() time.Time

	mu          sync.RWMutex
	byKid       map[string]*ecdsa.PublicKey
	fetchedAt   time.Time
	nextRefetch time.Time
	inflight    *keyRefresh
}

type keyRefresh struct {
	done chan struct{}
	err  error // published by closing done
}

// Key implements [KeySource].
//
// On a miss it refetches once, because a miss is the expected shape of a
// rotation: the signer has published a new key that this cache has not seen.
func (r *RemoteKeys) Key(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	ttl := r.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	maxStale := r.MaxStale
	if maxStale <= 0 {
		maxStale = time.Hour
	}
	now := r.now()

	r.mu.RLock()
	k, known := r.byKid[kid]
	fresh := now.Sub(r.fetchedAt) < ttl
	r.mu.RUnlock()
	if known && fresh {
		return k, nil
	}

	err := r.refresh(ctx, kid, ttl)
	if ctx.Err() != nil {
		return nil, fmt.Errorf("%w: waiting for key set: %w", tsjwt.ErrNoKey, ctx.Err())
	}

	// Always read from the current set. A refresh may have withdrawn a
	// previously cached key while this lookup was waiting.
	r.mu.RLock()
	k, found := r.byKid[kid]
	age := r.now().Sub(r.fetchedAt)
	r.mu.RUnlock()
	if err != nil {
		if known && found {
			// A failed refresh does not advance fetchedAt, so a cached
			// key is usable only up to the absolute staleness ceiling.
			if age <= maxStale {
				return k, nil
			}
			return nil, fmt.Errorf("%w: cached key set is %s old (ceiling %s) and %s is unreachable: %v",
				tsjwt.ErrNoKey, age.Round(time.Second), maxStale, r.URL, err)
		}
		return nil, err
	}
	if found {
		return k, nil
	}
	return nil, fmt.Errorf("%w: kid %q is not in the published set", tsjwt.ErrNoKey, kid)
}

// refresh joins the same bounded fetch for all callers. Each caller can stop
// waiting without canceling the shared fetch or its eventual cache update.
func (r *RemoteKeys) refresh(ctx context.Context, kid string, ttl time.Duration) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: waiting for key set: %w", tsjwt.ErrNoKey, err)
	}
	minGap := r.MinRefetch
	if minGap <= 0 {
		minGap = 30 * time.Second
	}

	r.mu.Lock()
	now := r.now()
	_, known := r.byKid[kid]
	// A different lookup may have already refreshed after our cache read.
	if known && now.Sub(r.fetchedAt) < ttl {
		r.mu.Unlock()
		return nil
	}
	f := r.inflight
	if f == nil {
		// A known, stale key follows TTL rather than the unknown-key
		// throttle. Check for an in-flight fetch first so a caller can
		// share a fetch even when it could not start one itself.
		if !known && now.Before(r.nextRefetch) {
			r.mu.Unlock()
			return fmt.Errorf("%w: key set refetch is rate limited", tsjwt.ErrNoKey)
		}
		f = &keyRefresh{done: make(chan struct{})}
		r.inflight = f
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		go r.finishRefresh(fetchCtx, cancel, f, minGap)
	}
	r.mu.Unlock()

	select {
	case <-f.done:
		return f.err
	case <-ctx.Done():
		return fmt.Errorf("%w: waiting for key set: %w", tsjwt.ErrNoKey, ctx.Err())
	}
}

func (r *RemoteKeys) finishRefresh(ctx context.Context, cancel context.CancelFunc, f *keyRefresh, minGap time.Duration) {
	defer cancel()
	parsed, err := r.fetch(ctx)

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if err == nil {
		r.byKid = parsed
		r.fetchedAt = now
		r.nextRefetch = now.Add(minGap)
	} else {
		r.nextRefetch = now.Add(min(minGap, time.Second))
	}
	f.err = err
	r.inflight = nil
	close(f.done)
}

func (r *RemoteKeys) fetch(ctx context.Context) (map[string]*ecdsa.PublicKey, error) {
	cl := r.Client
	if cl == nil {
		cl = &http.Client{}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", tsjwt.ErrNoKey, err)
	}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch key set: %v", tsjwt.ErrNoKey, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: key set returned %s", tsjwt.ErrNoKey, resp.Status)
	}
	var set keys.JWKS
	// A key set is small. Cap the read so a hostile or broken endpoint
	// cannot exhaust memory here.
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("%w: key set is not JSON: %v", tsjwt.ErrNoKey, err)
	}

	parsed := make(map[string]*ecdsa.PublicKey, len(set.Keys))
	for _, jwk := range set.Keys {
		pub, err := jwkToPublic(jwk)
		if err != nil {
			// Skip a key this package cannot use rather than
			// rejecting the whole set: a signer may publish a
			// type we do not verify.
			continue
		}
		parsed[jwk.Kid] = pub
	}
	if len(parsed) == 0 {
		return nil, fmt.Errorf("%w: key set held no usable ES256 key", tsjwt.ErrNoKey)
	}

	return parsed, nil
}

func (r *RemoteKeys) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// jwkToPublic converts a JWK to a public key, accepting only EC P-256 keys
// marked for ES256 signatures.
//
// This is the second half of the algorithm-confusion defence. The verifier
// only ever runs ES256, and this refuses to load a key of any other type, so
// a signer that published an RSA or symmetric key could not steer a verifier
// onto it.
func jwkToPublic(j keys.JWK) (*ecdsa.PublicKey, error) {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return nil, fmt.Errorf("unsupported key type %q/%q", j.Kty, j.Crv)
	}
	if j.Alg != "" && j.Alg != "ES256" {
		return nil, fmt.Errorf("unsupported alg %q", j.Alg)
	}
	if j.Use != "" && j.Use != "sig" {
		return nil, fmt.Errorf("key is not for signatures")
	}
	// Coordinate decode and on-curve validation live in keys.PublicFromXY,
	// which uses the stdlib's ParseUncompressedPublicKey to reject an off-curve
	// point or the point at infinity. One source of truth, no deprecated API.
	pub, err := keys.PublicFromXY(j.X, j.Y)
	if err != nil {
		return nil, err
	}
	// The kid is defined as the RFC 7638 thumbprint of the key, so verify the
	// declared kid actually derives from this key. Otherwise a publisher could
	// label an attacker-chosen key with a kid a token names, and this cache
	// would select that key to verify the token. A mismatched key is skipped
	// (like any key this package cannot use) rather than trusted.
	tp, err := keys.Thumbprint(pub)
	if err != nil {
		return nil, err
	}
	if j.Kid != tp {
		return nil, fmt.Errorf("kid %q does not match key thumbprint", j.Kid)
	}
	return pub, nil
}
