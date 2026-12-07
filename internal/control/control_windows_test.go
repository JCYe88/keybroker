//go:build windows

package control

import (
	"path/filepath"
	"testing"

	"keybroker/internal/fsutil"
)

// fakeHandlerForWindows records the ops it saw and answers with fixed results,
// so the round-trip test can drive unlock and status without a real broker.
type fakeHandlerForWindows struct {
	ops   []string
	state string
}

func (h *fakeHandlerForWindows) Unlock(pass string) error {
	h.ops = append(h.ops, "unlock")
	// A correct passphrase is the only one this fake accepts.
	if pass != "pass-EXAMPLE" {
		return ErrWrongPassphrase
	}
	return nil
}

func (h *fakeHandlerForWindows) Reload(pass string) error {
	h.ops = append(h.ops, "reload")
	return nil
}

func (h *fakeHandlerForWindows) Status() string {
	h.ops = append(h.ops, "status")
	return h.state
}

// TestControlSocketRoundTripWindows is D4/AC7: the AF_UNIX control socket works
// on Windows inside a private temp home. It listens, answers status, and unlocks
// with a fake passphrase, proving the socket and the client work end to end.
func TestControlSocketRoundTripWindows(t *testing.T) {
	// The home must be private (owner-only ACL) because Listen checks it.
	home := filepath.Join(t.TempDir(), "kbhome")
	if err := fsutil.EnsurePrivateDir(home); err != nil {
		t.Fatalf("create private home: %v", err)
	}
	h := &fakeHandlerForWindows{state: "sealed"}
	srv, err := Listen(filepath.Join(home, "broker.sock"), h)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })

	resp, err := Send(srv.path, Request{Op: OpStatus})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !resp.OK || resp.State != "sealed" {
		t.Fatalf("status resp = %+v, want ok state=sealed", resp)
	}

	resp, err = Send(srv.path, Request{Op: OpUnlock, Passphrase: "pass-EXAMPLE"})
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if !resp.OK {
		t.Fatalf("unlock resp = %+v, want ok", resp)
	}

	// A wrong passphrase is refused with the fixed text and never echoes the
	// passphrase.
	resp, err = Send(srv.path, Request{Op: OpUnlock, Passphrase: "wrong-EXAMPLE"})
	if err != nil {
		t.Fatalf("wrong unlock: %v", err)
	}
	if resp.OK || resp.Error != "wrong passphrase" {
		t.Fatalf("wrong unlock resp = %+v, want ok=false error=\"wrong passphrase\"", resp)
	}
}
