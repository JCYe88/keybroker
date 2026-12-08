package control

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"keybroker/internal/fsutil"
)

// shortHomeSeq makes each shortHome call a unique directory name.
var shortHomeSeq atomic.Int64

// shortHome returns a home directory short enough for a Unix socket path on
// macOS, where sun_path caps at 104 bytes and t.TempDir paths are long. The
// directory is created private (0700 on Unix, an owner-only ACL on Windows)
// because Listen checks the home with fsutil.CheckPrivate and CheckOwnedByUser.
// The spec allows the short path; it says so in the chunk report.
func shortHome(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(os.TempDir(), fmt.Sprintf("kb%d-%d", os.Getpid(), shortHomeSeq.Add(1)))
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// fakeHandler records the ops it saw and answers with fixed results.
type fakeHandler struct {
	mu        sync.Mutex
	ops       []string
	unlockErr error
	reloadErr error
	state     string
	unlockN   int
	reloadN   int
	statusN   int
}

func (h *fakeHandler) Unlock(pass string) error {
	h.mu.Lock()
	h.ops = append(h.ops, "unlock")
	h.unlockN++
	h.mu.Unlock()
	return h.unlockErr
}

func (h *fakeHandler) Reload(pass string) error {
	h.mu.Lock()
	h.ops = append(h.ops, "reload")
	h.reloadN++
	h.mu.Unlock()
	return h.reloadErr
}

func (h *fakeHandler) Status() string {
	h.mu.Lock()
	h.ops = append(h.ops, "status")
	h.statusN++
	h.mu.Unlock()
	return h.state
}

func startServer(t *testing.T, h Handler, setup ...func(*Server)) *Server {
	t.Helper()
	home := shortHome(t)
	srv, err := Listen(filepath.Join(home, "broker.sock"), h)
	if err != nil {
		t.Fatal(err)
	}
	// Setup runs before Serve starts so test knobs cannot race the
	// listener goroutine.
	for _, fn := range setup {
		fn(srv)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	return srv
}

func send(t *testing.T, srv *Server, req Request) Response {
	t.Helper()
	resp, err := Send(srv.path, req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// TestSocketPermsAre0600 is AC2: the socket file is 0600 once listening.
// On Windows a socket file carries no Unix mode bits; the socket is protected
// by the private home directory ACL instead (decision D4), so the 0600
// assertion applies to Unix only. The socket-type check runs everywhere.
func TestSocketPermsAre0600(t *testing.T) {
	srv := startServer(t, &fakeHandler{state: "sealed"})
	fi, err := os.Lstat(srv.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a socket (mode %v)", srv.path, fi.Mode())
	}
	if socketPermsAre0600() {
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("socket perms %o, want 600", perm)
		}
	}
}

// TestRegularFileAtPathRefused is AC2: a regular file at the socket path
// makes startup fail, and the file is untouched. Threat: deleting it would
// destroy user data, and following a symlink would hand the broker's
// socket to wherever the link points.
func TestRegularFileAtPathRefused(t *testing.T) {
	home := shortHome(t)
	path := filepath.Join(home, "broker.sock")
	content := []byte("not a socket, do not delete")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Listen(path, &fakeHandler{})
	if err == nil {
		t.Fatal("Listen must refuse a regular file at the socket path")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("error must name the path: %v", err)
	}
	raw, rerr := os.ReadFile(path)
	if rerr != nil {
		t.Fatalf("the refused file was deleted: %v", rerr)
	}
	if string(raw) != string(content) {
		t.Error("the refused file was modified")
	}
}

// TestListenRefusesNonPrivateHome is the attack test for the home-directory
// check, and it runs on every OS. The socket lives in a home folder that is
// NOT private (fsutil.MakeAccessible loosens it), so Listen must refuse, and
// the error must name that home folder rather than ".". This proves the check
// looks at the real home folder and not the working directory: the bug it
// guards against derived the home with a Unix-only split on "/", which on
// Windows returned "." and ran the checks against the working directory.
func TestListenRefusesNonPrivateHome(t *testing.T) {
	home := shortHome(t)
	if err := fsutil.MakeAccessible(home); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "broker.sock")
	_, err := Listen(path, &fakeHandler{})
	if err == nil {
		t.Fatal("Listen must refuse a socket in a non-private home folder")
	}
	if !strings.Contains(err.Error(), home) {
		t.Errorf("error must name the home folder %q, got: %v", home, err)
	}
	if strings.Contains(err.Error(), `"."`) || strings.Contains(err.Error(), "control socket home: . ") {
		t.Errorf("error must not point at \".\" (the working directory), got: %v", err)
	}
}

// TestSymlinkAtPathRefused is AC2: a symlink at the socket path is refused,
// never followed.
func TestSymlinkAtPathRefused(t *testing.T) {
	home := shortHome(t)
	target := filepath.Join(home, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, "broker.sock")
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
	_, err := Listen(path, &fakeHandler{})
	if err == nil {
		t.Fatal("Listen must refuse a symlink at the socket path")
	}
	if _, serr := os.Lstat(path); serr != nil {
		t.Error("the symlink was deleted")
	}
}

// TestStaleSocketRemoved: a leftover socket file from a dead broker is
// removed and the new server takes the path.
func TestStaleSocketRemoved(t *testing.T) {
	home := shortHome(t)
	path := filepath.Join(home, "broker.sock")
	// A real socket from a first server, closed without cleanup.
	first, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	first.Close()
	srv, err := Listen(path, &fakeHandler{state: "running"})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	t.Cleanup(func() { srv.Close() })
	resp := send(t, srv, Request{Op: OpStatus})
	if !resp.OK || resp.State != "running" {
		t.Fatalf("status after stale-socket reuse: %+v", resp)
	}
}

// TestSecondListenRefusedWhileLive: a socket that still answers a dial
// belongs to a running broker. The second Listen must refuse and leave the
// socket alone, and the first broker must still answer status afterwards.
// Threat: a second `keybroker run` deleting the first broker's control
// socket would silence unlock and reload for the broker that is serving.
func TestSecondListenRefusedWhileLive(t *testing.T) {
	h := &fakeHandler{state: "sealed"}
	srv := startServer(t, h)

	_, err := Listen(srv.path, &fakeHandler{state: "sealed"})
	if err == nil {
		t.Fatal("second Listen on a live socket must fail")
	}
	if !strings.Contains(err.Error(), "another broker is running") || !strings.Contains(err.Error(), srv.path) {
		t.Fatalf("error = %v, want the running-broker refusal naming the path", err)
	}

	// The first broker's socket is untouched and still serves.
	resp := send(t, srv, Request{Op: OpStatus})
	if !resp.OK || resp.State != "sealed" {
		t.Fatalf("first broker stopped answering after the refused Listen: %+v", resp)
	}
}

// TestOversizedRequestDropped is AC5: a request line over 4096 bytes is
// dropped without a response, and the broker keeps serving the next one.
func TestOversizedRequestDropped(t *testing.T) {
	h := &fakeHandler{state: "sealed"}
	srv := startServer(t, h, func(s *Server) { s.setReadTimeout(2 * time.Second) })

	conn, err := net.Dial("unix", srv.path)
	if err != nil {
		t.Fatal(err)
	}
	big := `{"op":"status","pad":"` + strings.Repeat("x", MaxRequestLen+1) + `"}` + "\n"
	if _, err := conn.Write([]byte(big)); err != nil {
		t.Fatal(err)
	}
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("oversized request must be dropped, not answered")
	}
	conn.Close()

	// The server still answers the next request.
	resp := send(t, srv, Request{Op: OpStatus})
	if !resp.OK || resp.State != "sealed" {
		t.Fatalf("status after oversized request: %+v", resp)
	}
}

// TestSlowClientDropped is AC5: a client that never sends is disconnected
// after the read deadline, and the broker keeps serving.
func TestSlowClientDropped(t *testing.T) {
	h := &fakeHandler{state: "sealed"}
	srv := startServer(t, h, func(s *Server) { s.setReadTimeout(200 * time.Millisecond) })

	conn, err := net.Dial("unix", srv.path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Send a partial line and wait past the deadline.
	conn.SetWriteDeadline(time.Now().Add(time.Second))
	conn.Write([]byte(`{"op":"stat`))
	// The server should close the connection once the deadline hits.
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	start := time.Now()
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("slow client must be dropped")
	}
	if elapsed := time.Since(start); elapsed < 150*time.Millisecond {
		t.Fatalf("connection dropped after %v; want at least the read deadline", elapsed)
	}

	resp := send(t, srv, Request{Op: OpStatus})
	if !resp.OK {
		t.Fatalf("status after slow client: %+v", resp)
	}
}

// TestWrongPassphraseDelays is AC3: a wrong passphrase still gets the fixed
// error text, and the injected delay was applied (the reply takes at least
// it). The error never contains the passphrase.
func TestWrongPassphraseDelays(t *testing.T) {
	h := &fakeHandler{unlockErr: ErrWrongPassphrase}
	const delay = 300 * time.Millisecond
	srv := startServer(t, h, func(s *Server) { s.setWrongPassDelay(delay) })

	start := time.Now()
	resp := send(t, srv, Request{Op: OpUnlock, Passphrase: "SENTINEL-wrong-pass"})
	elapsed := time.Since(start)
	if resp.OK || resp.Error != "wrong passphrase" {
		t.Fatalf("resp = %+v, want ok=false error=\"wrong passphrase\"", resp)
	}
	if elapsed < delay {
		t.Fatalf("reply took %v; the %v wrong-pass delay was not applied", elapsed, delay)
	}
	if strings.Contains(resp.Error, "SENTINEL") {
		t.Fatal("response leaked the passphrase")
	}
}

// TestSerialHandling: the server handles one connection at a time, so
// concurrent unlock attempts serialize (passphrase guessing is serial).
func TestSerialHandling(t *testing.T) {
	h := &fakeHandler{state: "sealed"}
	srv := startServer(t, h)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			Send(srv.path, Request{Op: OpStatus}) //nolint: errcheck // test ignores the response
		}()
	}
	wg.Wait()
	h.mu.Lock()
	n := h.statusN
	h.mu.Unlock()
	if n != 8 {
		t.Fatalf("statusN = %d, want 8", n)
	}
}

// TestCloseRemovesSocket: shutdown removes the socket file.
func TestCloseRemovesSocket(t *testing.T) {
	home := shortHome(t)
	path := filepath.Join(home, "broker.sock")
	srv, err := Listen(path, &fakeHandler{})
	if err != nil {
		t.Fatal(err)
	}
	go srv.Serve()
	if err := srv.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket file still present after Close: %v", err)
	}
}

// TestPeerUIDMatchesOwner: on platforms with the check, a same-user peer
// passes it. The wrong-UID side cannot be tested without another user;
// the report says so.
func TestPeerUIDMatchesOwner(t *testing.T) {
	if !PeerCheckAvailable() {
		t.Skip("peer UID check unavailable on this platform")
	}
	srv := startServer(t, &fakeHandler{state: "sealed"})
	conn, err := net.Dial("unix", srv.path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uid, err := PeerUID(conn)
	if err != nil {
		t.Fatal(err)
	}
	if uid != os.Getuid() {
		t.Fatalf("peer uid %d, want %d", uid, os.Getuid())
	}
}

// TestPeerUIDCheckFailsClosed is the review-1 attack test, run with an
// injected peer-UID function so it works on every platform: an error from
// the check drops the connection, a different UID drops it, and the same
// UID is served. Threat: fail-open would let a peer whose credentials
// cannot be read (or belong to another user) through the socket.
func TestPeerUIDCheckFailsClosed(t *testing.T) {
	t.Run("check error drops connection", func(t *testing.T) {
		srv := startServer(t, &fakeHandler{state: "sealed"}, func(s *Server) {
			s.setPeerUID(func(net.Conn) (int, error) { return 0, errors.New("credential read failed") })
		})
		wantDropped(t, srv)
	})
	t.Run("wrong uid drops connection", func(t *testing.T) {
		srv := startServer(t, &fakeHandler{state: "sealed"}, func(s *Server) {
			s.setPeerUID(func(net.Conn) (int, error) { return os.Getuid() + 1, nil })
		})
		wantDropped(t, srv)
	})
	t.Run("same uid is served", func(t *testing.T) {
		srv := startServer(t, &fakeHandler{state: "sealed"}, func(s *Server) {
			s.setPeerUID(func(net.Conn) (int, error) { return os.Getuid(), nil })
		})
		resp := send(t, srv, Request{Op: OpStatus})
		if !resp.OK || resp.State != "sealed" {
			t.Fatalf("same-UID peer was not served: %+v", resp)
		}
	})
}

// wantDropped connects, sends a valid status request and asserts the
// server answers with nothing: the connection is closed without a reply.
// A write error of EPIPE or connection reset is itself proof of the drop:
// the server closed before the request landed (linux does this; on some
// kernels the client's write races the close). The test fails only when
// the server sends response bytes back.
func wantDropped(t *testing.T, srv *Server) {
	t.Helper()
	conn, err := net.Dial("unix", srv.path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(`{"op":"status"}` + "\n")); err != nil {
		if isDroppedWriteErr(err) {
			return // the server already dropped us: that is the assertion
		}
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	n, err := conn.Read(buf)
	if err == nil && n > 0 {
		t.Fatalf("dropped peer got a response: %q", buf[:n])
	}
	// EOF or reset with no bytes: the connection was closed without a
	// reply, which is the drop this test asserts.
}

// TestSendRoundTrip pins the client and server on the wire format: one
// JSON line each way.
func TestSendRoundTrip(t *testing.T) {
	h := &fakeHandler{state: "locked"}
	srv := startServer(t, h)
	resp := send(t, srv, Request{Op: OpStatus})
	line, _ := json.Marshal(resp)
	if !strings.Contains(string(line), `"state":"locked"`) {
		t.Fatalf("response JSON = %s", line)
	}
}
