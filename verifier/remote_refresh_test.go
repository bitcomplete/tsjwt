package verifier_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bitcomplete/tsjwt"
	"github.com/bitcomplete/tsjwt/keys"
	"github.com/bitcomplete/tsjwt/verifier"
)

type jwksTransportFunc func(*http.Request) (*http.Response, error)

func (f jwksTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func refreshFixture(t *testing.T) (string, []byte) {
	t.Helper()
	ks, err := keys.NewSet()
	if err != nil {
		t.Fatal(err)
	}
	set := ks.JWKS()
	payload, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return set.Keys[0].Kid, payload
}

func jwksResponse(payload []byte) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Body:       io.NopCloser(bytes.NewReader(payload)),
	}
}

func TestRemoteKeysSharesRefreshAcrossCallerLifetimes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kid, payload := refreshFixture(t)
		started := make(chan struct{})
		publish := make(chan struct{})
		var attempts atomic.Int32
		rk := &verifier.RemoteKeys{
			URL: "https://signer.example/.well-known/jwks.json",
			Client: &http.Client{Transport: jwksTransportFunc(func(req *http.Request) (*http.Response, error) {
				if attempts.Add(1) == 1 {
					close(started)
				}
				select {
				case <-publish:
					return jwksResponse(payload), nil
				case <-req.Context().Done():
					return nil, req.Context().Err()
				}
			})},
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		first := make(chan error, 1)
		go func() {
			_, err := rk.Key(ctx, kid)
			first <- err
		}()
		<-started

		second := make(chan error, 1)
		go func() {
			_, err := rk.Key(context.Background(), kid)
			second <- err
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()

		select {
		case err := <-first:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("departing caller got %v, want context.Canceled", err)
			}
		default:
			t.Error("departing caller was still waiting for the shared refresh")
		}

		close(publish)
		if err := <-second; err != nil {
			t.Errorf("remaining caller could not read published key: %v", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("got %d fetches, want one shared fetch", got)
		}
	})
}

func TestRemoteKeysFailureBackoffAllowsOrdinaryRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kid, payload := refreshFixture(t)
		var attempts atomic.Int32
		rk := &verifier.RemoteKeys{
			URL:        "https://signer.example/.well-known/jwks.json",
			MinRefetch: 30 * time.Second,
			Client: &http.Client{Transport: jwksTransportFunc(func(_ *http.Request) (*http.Response, error) {
				if attempts.Add(1) == 1 {
					return &http.Response{
						StatusCode: http.StatusServiceUnavailable,
						Status:     "503 Service Unavailable",
						Body:       http.NoBody,
					}, nil
				}
				return jwksResponse(payload), nil
			})},
		}

		ctx := context.Background()
		if _, err := rk.Key(ctx, kid); !errors.Is(err, tsjwt.ErrNoKey) {
			t.Fatalf("endpoint outage: got %v, want ErrNoKey", err)
		}
		if _, err := rk.Key(ctx, kid); !errors.Is(err, tsjwt.ErrNoKey) {
			t.Errorf("within failure backoff: got %v, want ErrNoKey", err)
		}
		if got := attempts.Load(); got != 1 {
			t.Errorf("within failure backoff: got %d fetches, want one", got)
		}
		time.Sleep(time.Second)
		if _, err := rk.Key(ctx, kid); err != nil {
			t.Errorf("temporary outage still blocks a healthy endpoint: %v", err)
		}
	})
}

func TestRemoteKeysFetchHasIndependentDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		kid, _ := refreshFixture(t)
		rk := &verifier.RemoteKeys{
			URL: "https://signer.example/.well-known/jwks.json",
			Client: &http.Client{Transport: jwksTransportFunc(func(req *http.Request) (*http.Response, error) {
				if _, ok := req.Context().Deadline(); !ok {
					t.Error("shared fetch had no deadline")
					return nil, errors.New("missing deadline")
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			})},
		}
		started := time.Now()
		if _, err := rk.Key(context.Background(), kid); !errors.Is(err, tsjwt.ErrNoKey) {
			t.Errorf("timed out fetch: got %v, want ErrNoKey", err)
		}
		if elapsed := time.Since(started); elapsed != 10*time.Second {
			t.Errorf("shared fetch ran for %v, want 10s", elapsed)
		}
	})
}
