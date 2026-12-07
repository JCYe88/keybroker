//go:build !windows

package service

import "errors"

// notSupportedMessage is the refusal `keybroker service install|uninstall`
// gives on platforms other than macOS. Start at login is macOS-only (launchd);
// the message is unchanged from before KB-017 so Linux and macOS behave the
// same.
const notSupportedMessage = "start at login is macOS only for now"

// notSupportedError is the error Install and Uninstall return on non-macOS,
// non-Windows platforms.
func notSupportedError() error {
	return errors.New(notSupportedMessage)
}
