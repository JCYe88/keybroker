package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"keybroker/internal/config"
)

// exampleKey is an obvious fake, never a real key.
const exampleKey = "sk-EXAMPLE-0000000000000000000000"

func testService(upstream string) *config.Service {
	return &config.Service{
		Name:       "fake",
		Upstream:   upstream,
		AuthHeader: "Authorization",
		AuthFormat: "Bearer {secret}",
		VerifyPath: "/v1/models",
	}
}

func verifyCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// TestVerifyKeySuccess proves the verify request is exactly one GET on the
// verify path, carrying only the auth header and User-Agent, and that 200 is
// accepted.
func TestVerifyKeySuccess(t *testing.T) {
	var count int32
	var sawCookie, sawSecondAuth bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/v1/models" {
			t.Errorf("path = %q, want /v1/models", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer "+exampleKey {
			t.Errorf("Authorization = %q, want %q", got, "Bearer "+exampleKey)
		}
		if got := r.Header.Get("User-Agent"); got != "keybroker" {
			t.Errorf("User-Agent = %q, want keybroker", got)
		}
		if r.Header.Get("Cookie") != "" {
			sawCookie = true
		}
		if n := len(r.Header.Values("Authorization")); n > 1 {
			sawSecondAuth = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	err := VerifyKey(verifyCtx(t), srv.Client().Transport, testService(srv.URL), exampleKey)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if got := atomic.LoadInt32(&count); got != 1 {
		t.Errorf("handler ran %d times, want 1", got)
	}
	if sawCookie {
		t.Error("a Cookie header was sent")
	}
	if sawSecondAuth {
		t.Error("a second Authorization header was sent")
	}
}

// TestVerifyKeyXApiKeyOnly proves a "{secret}" format puts the key in
// svc.AuthHeader only, with no stray Authorization header.
func TestVerifyKeyXApiKeyOnly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("x-api-key"); got != exampleKey {
			t.Errorf("x-api-key = %q, want the key", got)
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("an Authorization header was sent for an x-api-key service")
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	svc := testService(srv.URL)
	svc.AuthHeader = "x-api-key"
	svc.AuthFormat = "{secret}"
	if err := VerifyKey(verifyCtx(t), srv.Client().Transport, svc, exampleKey); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
}

// TestVerifyKeyRejected proves 401 and 403 are reported as "rejected", and
// that the 403 message mentions --no-verify.
func TestVerifyKeyRejected(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			t.Cleanup(srv.Close)

			err := VerifyKey(verifyCtx(t), srv.Client().Transport, testService(srv.URL), exampleKey)
			if err == nil {
				t.Fatal("expected rejection, got nil")
			}
			var ve *VerifyError
			if !errors.As(err, &ve) {
				t.Fatalf("error is not a *VerifyError: %v", err)
			}
			if ve.Kind != "rejected" {
				t.Errorf("Kind = %q, want rejected", ve.Kind)
			}
			if ve.Status != status {
				t.Errorf("Status = %d, want %d", ve.Status, status)
			}
			msg := err.Error()
			if !strings.Contains(msg, "Nothing was saved.") {
				t.Errorf("error does not say nothing was saved: %q", msg)
			}
			if status == http.StatusForbidden && !strings.Contains(msg, "--no-verify") {
				t.Errorf("403 error does not mention --no-verify: %q", msg)
			}
		})
	}
}

// TestVerifyKeyUnexpectedStatus proves statuses other than 2xx and 401/403,
// including 3xx, refuse and the error names the status.
func TestVerifyKeyUnexpectedStatus(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusNotFound, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
			}))
			t.Cleanup(srv.Close)

			err := VerifyKey(verifyCtx(t), srv.Client().Transport, testService(srv.URL), exampleKey)
			if err == nil {
				t.Fatal("expected refusal, got nil")
			}
			var ve *VerifyError
			if !errors.As(err, &ve) {
				t.Fatalf("error is not a *VerifyError: %v", err)
			}
			if ve.Kind != "unexpected status" {
				t.Errorf("Kind = %q, want unexpected status", ve.Kind)
			}
			if ve.Status != status {
				t.Errorf("Status = %d, want %d", ve.Status, status)
			}
			if !strings.Contains(err.Error(), fmt.Sprint(status)) {
				t.Errorf("error does not name the status %d: %q", status, err)
			}
			busy := status == http.StatusTooManyRequests || status >= 500
			lower := strings.ToLower(err.Error())
			switch busy {
			case true:
				if !strings.Contains(lower, "try again later") {
					t.Errorf("%d error does not say try again later: %q", status, err)
				}
			case false:
				if strings.Contains(lower, "try again later") {
					t.Errorf("%d error should not say try again later: %q", status, err)
				}
			}
		})
	}
}

// TestVerifyKeyRedirectNotFollowed proves a 302 pointing at another TLS
// server is refused and the second server receives no request: the key is
// never sent to a host other than the pinned upstream.
func TestVerifyKeyRedirectNotFollowed(t *testing.T) {
	var bCount int32
	b := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&bCount, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(b.Close)

	a := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, b.URL+"/stolen", http.StatusFound)
	}))
	t.Cleanup(a.Close)

	err := VerifyKey(verifyCtx(t), a.Client().Transport, testService(a.URL), exampleKey)
	if err == nil {
		t.Fatal("expected refusal, got nil")
	}
	if got := atomic.LoadInt32(&bCount); got != 0 {
		t.Errorf("redirect target received %d requests, want 0", got)
	}
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Status != http.StatusFound {
		t.Errorf("expected a refused 302, got: %v", err)
	}
}

// TestVerifyKeyTLSFailure proves an untrusted certificate refuses the key
// and no request reaches the handler.
func TestVerifyKeyTLSFailure(t *testing.T) {
	var count int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	err := VerifyKey(verifyCtx(t), DefaultTransport(), testService(srv.URL), exampleKey)
	if err == nil {
		t.Fatal("expected refusal for a self-signed certificate, got nil")
	}
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Kind != "unreachable" {
		t.Errorf("expected an unreachable error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "certificate") {
		t.Errorf("error does not mention the certificate problem: %q", err)
	}
	if strings.Contains(err.Error(), exampleKey) {
		t.Errorf("error echoes the key: %q", err)
	}
	if got := atomic.LoadInt32(&count); got != 0 {
		t.Errorf("handler ran %d times, want 0", got)
	}
}

// TestVerifyKeyUnreachable proves a closed server refuses the key and the
// error names the host.
func TestVerifyKeyUnreachable(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	url := srv.URL
	srv.Close()

	err := VerifyKey(verifyCtx(t), DefaultTransport(), testService(url), exampleKey)
	if err == nil {
		t.Fatal("expected refusal, got nil")
	}
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Kind != "unreachable" {
		t.Fatalf("expected an unreachable error, got: %v", err)
	}
	host := strings.TrimPrefix(url, "https://")
	if !strings.Contains(err.Error(), host) {
		t.Errorf("error does not name the host %q: %q", host, err)
	}
}

// TestVerifyKeyTimeout proves a hanging handler is cut off by the context
// deadline.
func TestVerifyKeyTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) }) // runs before srv.Close (LIFO)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := VerifyKey(ctx, srv.Client().Transport, testService(srv.URL), exampleKey)
	if err == nil {
		t.Fatal("expected a timeout refusal, got nil")
	}
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Kind != "unreachable" {
		t.Errorf("expected an unreachable error, got: %v", err)
	}
}

// TestVerifyKeyErrorEchoesNothing proves a response whose body and header
// contain the key produces an error containing neither.
func TestVerifyKeyErrorEchoesNothing(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Upstream-Note", "key "+exampleKey+" rejected")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "invalid key: "+exampleKey)
	}))
	t.Cleanup(srv.Close)

	err := VerifyKey(verifyCtx(t), srv.Client().Transport, testService(srv.URL), exampleKey)
	if err == nil {
		t.Fatal("expected rejection, got nil")
	}
	if strings.Contains(err.Error(), exampleKey) {
		t.Errorf("error echoes the key: %q", err)
	}
	if strings.Contains(err.Error(), "X-Upstream-Note") {
		t.Errorf("error echoes a response header: %q", err)
	}
}

// failingRoundTripper fails the test if it is ever called.
type failingRoundTripper struct{ t *testing.T }

func (f failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Error("RoundTrip was called; no request may be sent")
	return nil, errors.New("must not be called")
}

// TestVerifyKeyRefusesPlainHTTP proves a non-https upstream refuses before
// any request is sent: secrets are never sent over plain http.
func TestVerifyKeyRefusesPlainHTTP(t *testing.T) {
	svc := testService("http://127.0.0.1:1")
	err := VerifyKey(verifyCtx(t), failingRoundTripper{t}, svc, exampleKey)
	if err == nil {
		t.Fatal("expected refusal for a plain http upstream, got nil")
	}
	if !strings.Contains(err.Error(), "Nothing was saved.") {
		t.Errorf("error does not say nothing was saved: %q", err)
	}
}
