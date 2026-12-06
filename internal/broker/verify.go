package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"keybroker/internal/config"
)

// verifyMaxBody is the most of the verify response body VerifyKey reads
// before discarding it. The body never influences the result, so a huge or
// hostile response cannot exhaust memory.
const verifyMaxBody = 64 << 10 // 64 KiB

// VerifyError describes why a key check failed. Kind classifies the failure
// and Status carries the HTTP status code for the "rejected" and
// "unexpected status" kinds. Cause carries the underlying transport error
// for the "unreachable" kind; it never holds the response body or headers.
type VerifyError struct {
	Kind   string // "rejected", "unexpected status" or "unreachable"
	Host   string
	Status int   // 0 for "unreachable"
	Cause  error // transport error for "unreachable"; nil otherwise
}

// Unwrap returns Cause so callers can inspect it with errors.Is or errors.As.
func (e *VerifyError) Unwrap() error { return e.Cause }

// Error formats the failure for the user. It never contains the key, the
// response body or any response header value.
func (e *VerifyError) Error() string {
	switch e.Kind {
	case "rejected":
		msg := fmt.Sprintf("%s rejected the key (status %d). Nothing was saved. Check the key at the provider, then run add again.", e.Host, e.Status)
		if e.Status == http.StatusForbidden {
			msg += " The key may not be allowed to call the verify endpoint. If you are sure the key is valid, add the service with --no-verify."
		}
		return msg
	case "unexpected status":
		if e.Status == http.StatusTooManyRequests || e.Status >= 500 {
			return fmt.Sprintf("%s answered the key check with status %d; the provider is busy or failing. Nothing was saved. Try again later, or if you trust this upstream, add the service with --no-verify.", e.Host, e.Status)
		}
		return fmt.Sprintf("%s answered the key check with an unexpected status %d. Nothing was saved. The service may not expose the verify endpoint; if you trust this upstream, add the service with --no-verify.", e.Host, e.Status)
	default: // "unreachable"
		if e.Cause != nil {
			return fmt.Sprintf("could not reach %s to check the key (%v). Nothing was saved. Check your connection, or if you trust this upstream, add the service with --no-verify.", e.Host, e.Cause)
		}
		return fmt.Sprintf("could not reach %s to check the key. Nothing was saved. Check your connection, or if you trust this upstream, add the service with --no-verify.", e.Host)
	}
}

// VerifyKey sends exactly one GET request with the secret to svc.Upstream +
// svc.VerifyPath and returns nil only when the provider answers 2xx.
//
// Threats this check defends against, and the checks it uses:
//
//   - Key sent to the wrong host. The URL scheme must be "https" and the
//     request host must equal the host of svc.Upstream, checked before the
//     request is sent. svc.VerifyPath is revalidated with
//     config.CheckVerifyPath so a crafted path cannot redirect the request.
//   - Redirect leak. The request goes through rt.RoundTrip directly, never
//     http.Client: Go's client follows redirects and only strips
//     Authorization (not x-api-key) on cross-host redirects, so a malicious
//     or compromised upstream could receive the key at a second host.
//   - Key echoed in errors. Errors name only the host, the status code and,
//     for transport failures, the transport error text (which Go fills with
//     the URL and the network failure, never request headers); the response
//     body is read at most 64 KiB into io.Discard and no response header
//     value is ever inspected or printed.
func VerifyKey(ctx context.Context, rt http.RoundTripper, svc *config.Service, secret string) error {
	if err := config.CheckVerifyPath(svc.VerifyPath); err != nil {
		return err
	}
	upstream, err := url.Parse(svc.Upstream)
	if err != nil || upstream.Scheme != "https" || upstream.Host == "" {
		return errors.New("cannot check the key: the service upstream is not a valid https URL. Nothing was saved.")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc.Upstream+svc.VerifyPath, nil)
	if err != nil {
		return errors.New("cannot check the key: could not build the request. Nothing was saved.")
	}
	if req.URL.Scheme != "https" || req.URL.Host != upstream.Host {
		// Fail closed before anything leaves the machine: the key would go
		// somewhere other than the pinned upstream.
		return fmt.Errorf("cannot check the key: the verify request would not go to %s. Nothing was saved.", upstream.Host)
	}
	req.Header.Set(svc.AuthHeader, strings.Replace(svc.AuthFormat, "{secret}", secret, 1))
	req.Header.Set("User-Agent", "keybroker")

	resp, err := rt.RoundTrip(req)
	if err != nil {
		return &VerifyError{Kind: "unreachable", Host: upstream.Host, Cause: err}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, verifyMaxBody)) // drain for connection reuse; the body never affects the result

	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return &VerifyError{Kind: "rejected", Host: upstream.Host, Status: resp.StatusCode}
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	default:
		// Includes 3xx: the request went through RoundTrip, so a redirect
		// response is reported, never followed.
		return &VerifyError{Kind: "unexpected status", Host: upstream.Host, Status: resp.StatusCode}
	}
}
