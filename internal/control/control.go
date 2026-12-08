// Package control is the broker's private Unix socket: the only way a
// sealed broker gets its passphrase, and the way `keybroker reload` tells a
// running broker to re-read its config.
//
// Protocol: one JSON request line in, one JSON response line out, then the
// broker closes the connection. Requests are capped at 4096 bytes and get
// a 5 second read deadline; the server handles one connection at a time so
// passphrase guessing is serial, and sleeps one second after a wrong
// passphrase before replying.
//
// Threat: any local process must be unable to unseal the broker without the
// passphrase. The socket lives in a 0700 home directory and is chmod 0600,
// so only the owner can connect; on linux the broker also reads the peer's
// UID and refuses anyone else (peer_linux.go), and elsewhere the
// permissions are the whole check (peer_other.go). On Windows the socket is
// an AF_UNIX socket protected by the private, owner-only ACL of the home
// directory (decision D4); there is no peer-credential check there, so the
// directory ACL is the whole check. Nothing here stores the passphrase: it
// is used to open the vault and then wiped from memory.
package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"time"

	"keybroker/internal/fsutil"
)

// Operation names for the control protocol. The op strings are a contract
// between the CLI and the broker.
const (
	OpUnlock = "unlock"
	OpReload = "reload"
	OpStatus = "status"
)

// MaxRequestLen caps one request line. A passphrase of up to ~4 KiB is far
// past any real vault passphrase, and the cap stops a peer from making the
// broker buffer an unbounded line.
const MaxRequestLen = 4096

// ReadTimeout is how long one connection may take to send its request line.
// A slow client is dropped, not queued: the server handles one connection
// at a time.
const ReadTimeout = 5 * time.Second

// WrongPassDelay is how long the server sleeps after a wrong passphrase
// before replying. It makes online guessing against the socket serial and
// slow. It is a variable so tests can lower it; never lower it in production.
var WrongPassDelay = time.Second

// Request is one control request line.
type Request struct {
	Op         string `json:"op"`
	Passphrase string `json:"passphrase,omitempty"`
}

// Response is one control response line. State is only set for the status
// op: "sealed", "running" or "locked". Error text never contains the
// passphrase.
type Response struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
	State string `json:"state,omitempty"`
}

// Handler runs one control operation. Unlock and Reload receive the
// passphrase as a string; implementations must not store it, must not put
// it in an error, and should zero their byte-slice copies after use.
type Handler interface {
	Unlock(passphrase string) error
	Reload(passphrase string) error
	Status() string
}

// Server is the control socket listener.
type Server struct {
	path           string
	handler        Handler
	ln             net.Listener
	readTimeout    time.Duration               // zero means ReadTimeout; tests lower it
	wrongPassDelay time.Duration               // zero means WrongPassDelay; tests lower it
	peerUID        func(net.Conn) (int, error) // nil means the platform PeerUID
}

// Listen prepares and starts the control socket at path.
//
// Checks, in order, and the threat each defends against:
//   - The socket path must sit inside a real home folder: filepath.Dir(path)
//     may not be empty or ".". Threat: a bare socket path would make the
//     checks below run against the working directory instead of the home, so
//     the owner and permission checks would protect the wrong folder. The
//     guard refuses rather than check the wrong directory (fail closed).
//   - The home directory must exist, be private and owned by the current user
//     (fsutil helpers). Threat: another user's process connecting to the
//     socket.
//   - If path already exists it must be a socket. A regular file, symlink,
//     directory or anything else is refused with an error naming the path,
//     and the file is left untouched: deleting it could destroy user data
//     or hide a symlink attack aimed at whatever the broker writes next.
//   - A leftover socket file from a dead broker is removed before listening.
//     A socket that still answers a dial is refused with "another broker is
//     running": removing it would silence the control channel of the broker
//     that is already serving.
//
// After the listen succeeds the socket is chmod 0600 so only the owner can
// connect even if the home directory permissions were loosened later.
func Listen(path string, h Handler) (*Server, error) {
	dir := filepath.Dir(path)
	// Fail closed: the socket path must sit inside a real home folder. An empty
	// or "." directory means the path carried no directory component, so the
	// checks below would run against the working directory instead of the home;
	// refuse rather than check the wrong folder.
	if dir == "" || dir == "." {
		return nil, fmt.Errorf("control socket path %q is not inside a home folder", path)
	}
	if err := fsutil.CheckPrivate(dir); err != nil {
		return nil, fmt.Errorf("control socket home: %w", err)
	}
	if err := fsutil.CheckOwnedByUser(dir); err != nil {
		return nil, err
	}
	if err := clearStaleSocket(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", path, err)
	}
	// The socket itself gets the same 0600 as every secret-bearing file.
	// Connections can queue in the kernel's backlog before the chmod lands;
	// the 0700 home directory the socket file lives in covers that gap,
	// since only its owner can reach the file at all.
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, fmt.Errorf("chmod control socket: %w", err)
	}
	return &Server{path: path, handler: h, ln: ln, readTimeout: ReadTimeout, wrongPassDelay: WrongPassDelay}, nil
}

// setReadTimeout overrides the per-connection read deadline. Tests only.
func (s *Server) setReadTimeout(d time.Duration) { s.readTimeout = d }

// setWrongPassDelay overrides the anti-guessing sleep. Tests only.
func (s *Server) setWrongPassDelay(d time.Duration) { s.wrongPassDelay = d }

// setPeerUID replaces the peer-UID check. Tests only: it lets the
// fail-closed behavior run on platforms where the real check is absent.
func (s *Server) setPeerUID(fn func(net.Conn) (int, error)) { s.peerUID = fn }

// SetWrongPassDelayForTest overrides the anti-guessing sleep from another
// package's tests. It must be called before Serve starts. The delay stays
// nonzero in tests so the assertion "the delay was applied" remains
// meaningful.
func (s *Server) SetWrongPassDelayForTest(d time.Duration) { s.wrongPassDelay = d }

// Serve accepts connections one at a time until the listener is closed.
// Each connection gets one request line and one response line. A connection
// that is too big, too slow or sends garbage is dropped without a response;
// the server keeps serving the next one.
func (s *Server) Serve() error {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			// Closed by Close; a normal shutdown.
			return err
		}
		s.handle(conn)
	}
}

// Close stops the listener and removes the socket file. The file is removed
// here and nowhere else: a socket file left behind would be refused by the
// next startup only if it were not a socket, and a stale socket file is
// harmless but noisy.
func (s *Server) Close() error {
	err := s.ln.Close()
	if rmErr := os.Remove(s.path); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
		return errors.Join(err, rmErr)
	}
	return err
}

// handle processes one connection. Errors on the wire drop the connection;
// only protocol-level refusals get a response line.
func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(s.readTimeout)); err != nil {
		return
	}
	// Peer UID check where the OS and standard library support it (linux).
	// Threat: a process running as a different user reaching the socket
	// through a path the directory permissions do not cover (for example a
	// bind mount or an inherited fd). Fail closed: any error reading the
	// peer's UID drops the connection. Elsewhere the 0600 socket inside the
	// 0700 home directory is the check; see peer_other.go.
	if s.peerUID != nil {
		uid, err := s.peerUID(conn)
		if err != nil || uid != os.Getuid() {
			return // refuse silently: the peer learns nothing
		}
	} else if PeerCheckAvailable() {
		uid, err := PeerUID(conn)
		if err != nil || uid != os.Getuid() {
			return // refuse silently: the peer learns nothing
		}
	}
	line, err := readLine(conn)
	if err != nil {
		return // oversized or timed out or closed: drop it
	}
	var req Request
	if json.Unmarshal(line, &req) != nil {
		return
	}
	resp := s.dispatch(&req)
	buf, err := json.Marshal(resp)
	if err != nil {
		return
	}
	buf = append(buf, '\n')
	// A failed write means the peer went away; nothing to report.
	_, _ = conn.Write(buf) // connection already gone; close error is not actionable
}

// dispatch runs one request against the handler. Wrong passphrase answers
// with the fixed text after the anti-guessing sleep. The passphrase is
// converted to a byte slice only to be wiped after use; the handler keeps
// its own responsibility for the string it received.
func (s *Server) dispatch(req *Request) Response {
	switch req.Op {
	case OpUnlock, OpReload:
		pass := []byte(req.Passphrase)
		var err error
		if req.Op == OpUnlock {
			err = s.handler.Unlock(string(pass))
		} else {
			err = s.handler.Reload(string(pass))
		}
		for i := range pass {
			pass[i] = 0
		}
		if err != nil {
			if errors.Is(err, ErrWrongPassphrase) {
				// Sleep before replying so online guessing is slow.
				time.Sleep(s.wrongPassDelay)
				return Response{Error: "wrong passphrase"}
			}
			// Handler errors must never quote the passphrase; the
			// handlers in cmd/keybroker guarantee that.
			return Response{Error: err.Error()}
		}
		return Response{OK: true}
	case OpStatus:
		return Response{OK: true, State: s.handler.Status()}
	default:
		return Response{Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}

// ErrWrongPassphrase marks an error as "the passphrase was wrong" so the
// server applies the anti-guessing delay. Handlers wrap vault.ErrWrongPassphrase.
var ErrWrongPassphrase = errors.New("wrong passphrase")

// readLine reads one \n-terminated line of at most MaxRequestLen bytes.
// A line longer than the cap, or a read that times out, returns an error
// and the caller drops the connection.
func readLine(r io.Reader) ([]byte, error) {
	br := bufio.NewReaderSize(r, MaxRequestLen+1)
	line, err := br.ReadSlice('\n')
	if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
		return nil, err
	}
	if len(line) > MaxRequestLen {
		return nil, errors.New("request line too long")
	}
	line = bytes.TrimRight(line, "\r\n")
	if len(line) == 0 {
		return nil, errors.New("empty request")
	}
	return line, nil
}

// clearStaleSocket removes a leftover socket file at path, refusing anything
// that is not a socket. Lstat, never Stat: a symlink at the path must be
// refused, not followed. A socket that still answers a dial belongs to a
// running broker and is left alone: removing it would silence the control
// channel of a broker that is still serving.
func clearStaleSocket(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket; remove it and start again", path)
	}
	// Dial before removing. A socket that accepts is a live broker's:
	// refuse instead of stealing its control channel. Anything that does
	// not answer within the timeout counts as live too; a stale socket
	// answers with connection refused immediately.
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err == nil {
		conn.Close()
		return fmt.Errorf("another broker is running (%s answers); stop it first", path)
	}
	if !isSocketRefused(err) {
		return fmt.Errorf("probe control socket %s: %w; if no broker is running, remove the file and start again", path, err)
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("remove stale control socket %s: %w", path, err)
	}
	return nil
}
