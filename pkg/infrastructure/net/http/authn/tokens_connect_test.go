package authn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func newTestPTE(t *testing.T) PhantomTokenExchange {
	t.Helper()
	pte, err := NewPhantomTokenExchange(WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	return pte
}

func setRetryInterval(t *testing.T, d time.Duration) {
	t.Helper()
	old := connectRetryInterval
	connectRetryInterval = d
	t.Cleanup(func() { connectRetryInterval = old })
}

func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return "http://" + addr
}

func TestConnectStopsWhenContextIsCanceledDuringRetryPause(t *testing.T) {
	setRetryInterval(t, time.Hour) // pausen får aldrig löpa ut: bara avbrottet kan avsluta
	pte := newTestPTE(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- pte.Connect(ctx, closedAddr(t)) }()
	time.Sleep(100 * time.Millisecond) // första försöket har misslyckats och loopen väntar
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Connect = %v, vill ha context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Connect avslutades inte efter avbrott")
	}
}

func TestConnectHonorsDeadlineAgainstProviderThatNeverAnswers(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	pte := newTestPTE(t)
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = pte.Connect(ctx, "http://"+ln.Addr().String())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Connect = %v, vill ha DeadlineExceeded", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("Connect tog %v", time.Since(start))
	}
}

func TestConnectDoesNotLeaveRetryGoroutineAfterCancel(t *testing.T) {
	setRetryInterval(t, 20*time.Millisecond)
	pte := newTestPTE(t)
	var attempts atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	pte2, _ := pte.(*phantomTokens)
	pte2.logger = slog.New(countAttempts{&attempts})
	done := make(chan error, 1)
	go func() { done <- pte.Connect(ctx, closedAddr(t)) }()
	for deadline := time.Now().Add(2 * time.Second); attempts.Load() < 2 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Connect = %v", err)
	}
	after := attempts.Load()
	time.Sleep(200 * time.Millisecond)
	if attempts.Load() != after {
		t.Fatalf("återförsök fortsatte efter avbrott: %d -> %d", after, attempts.Load())
	}
}

type countAttempts struct{ n *atomic.Int32 }

func (c countAttempts) Enabled(context.Context, slog.Level) bool { return true }
func (c countAttempts) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "failed to connect to oidc provider" {
		c.n.Add(1)
	}
	return nil
}
func (c countAttempts) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c countAttempts) WithGroup(string) slog.Handler      { return c }

func TestConnectStillRetriesUntilProviderIsAvailable(t *testing.T) {
	setRetryInterval(t, 20*time.Millisecond)
	var calls atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			http.Error(w, "inte redo", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,"pushed_authorization_request_endpoint":%q}`,
			srv.URL, srv.URL+"/auth", srv.URL+"/token", srv.URL+"/jwks", srv.URL+"/par")
	}))
	defer srv.Close()
	pte := newTestPTE(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if err := pte.Connect(ctx, srv.URL); err != nil {
		t.Fatalf("Connect = %v", err)
	}
	if calls.Load() < 3 {
		t.Fatalf("anrop = %d, vill ha minst 3 (två misslyckade, ett lyckat)", calls.Load())
	}
}
