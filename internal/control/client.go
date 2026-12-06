package control

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// ClientTimeout bounds one CLI request. Unlock and reload run PBKDF2
// inside the broker, so the window is generous but finite: a CLI hung on a
// dead socket still exits.
const ClientTimeout = 15 * time.Second

// Send connects to the control socket at path, sends one request and
// returns the one response line. The request JSON is built by the control
// package, so a CLI call site cannot forget the shape. The passphrase rides
// in the request struct only; it is never printed.
func Send(path string, req Request) (Response, error) {
	var resp Response
	conn, err := net.DialTimeout("unix", path, ClientTimeout)
	if err != nil {
		return resp, fmt.Errorf("connect to %s: %w (is the broker running?)", path, err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(ClientTimeout)); err != nil {
		return resp, err
	}
	line, err := json.Marshal(req)
	if err != nil {
		return resp, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return resp, fmt.Errorf("send request: %w", err)
	}
	buf, err := readLine(conn)
	if err != nil {
		return resp, fmt.Errorf("read response: %w", err)
	}
	if err := json.Unmarshal(buf, &resp); err != nil {
		return resp, fmt.Errorf("parse response: %w", err)
	}
	return resp, nil
}
