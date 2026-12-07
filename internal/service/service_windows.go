//go:build windows

package service

import "errors"

// notSupportedMessage is the refusal `keybroker service install|uninstall`
// gives on Windows (decision D6). Start at login is not implemented for Windows
// yet, so the command exits non-zero and points the user at `keybroker run` in
// a terminal instead. The CLI turns any returned error into exit status 1.
const notSupportedMessage = "start at login is not supported on Windows yet; run `keybroker run` in a terminal"

// notSupportedError is the error Install and Uninstall return on Windows.
func notSupportedError() error {
	return errors.New(notSupportedMessage)
}
