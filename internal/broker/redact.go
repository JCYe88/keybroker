package broker

import (
	"bytes"
	"io"
)

var redactedMarker = []byte("[REDACTED-BY-KEYBROKER]")

// redactor streams data to dst while replacing every occurrence of secret.
// It holds back len(secret)-1 bytes between writes so a secret split across
// two network chunks is still caught. Call Close to flush the tail.
type redactor struct {
	dst    io.Writer
	secret []byte
	buf    []byte
	flush  func()
}

func newRedactor(dst io.Writer, secret string, flush func()) *redactor {
	return &redactor{dst: dst, secret: []byte(secret), flush: flush}
}

func (r *redactor) Write(p []byte) (int, error) {
	r.buf = append(r.buf, p...)
	if bytes.Contains(r.buf, r.secret) {
		r.buf = bytes.ReplaceAll(r.buf, r.secret, redactedMarker)
	}
	keep := len(r.secret) - 1
	if len(r.buf) > keep {
		n := len(r.buf) - keep
		if _, err := r.dst.Write(r.buf[:n]); err != nil {
			return 0, err
		}
		r.buf = append(r.buf[:0], r.buf[n:]...)
		if r.flush != nil {
			r.flush()
		}
	}
	return len(p), nil
}

func (r *redactor) Close() error {
	if len(r.buf) == 0 {
		return nil
	}
	_, err := r.dst.Write(r.buf)
	r.buf = nil
	if r.flush != nil {
		r.flush()
	}
	return err
}

func redactString(s, secret string) string {
	if secret == "" {
		return s
	}
	return string(bytes.ReplaceAll([]byte(s), []byte(secret), redactedMarker))
}
