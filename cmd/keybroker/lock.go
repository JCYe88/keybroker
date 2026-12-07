package main

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"

	"keybroker/internal/broker"
	"keybroker/internal/config"
	"keybroker/internal/control"
	"keybroker/internal/fsutil"
	"keybroker/internal/prompt"
	"keybroker/internal/vault"
)

// revokeLinks maps a preset service name to the provider page where its
// keys can be revoked (decision D7). The link is used only when the service
// name matches a preset AND its upstream equals that preset's default
// upstream, so a service that merely shares a preset name but points at
// another host never sends the user to the wrong dashboard.
var revokeLinks = map[string]string{
	"openai":    "https://platform.openai.com/api-keys",
	"anthropic": "https://platform.claude.com/settings/keys",
	"github":    "https://github.com/settings/tokens",
}

// cmdLock is the panic button (KB-009). It needs no passphrase and works
// whether or not a broker is running (decision D2): the running broker sees
// the lock file on its next request, and a broker started later reads it at
// startup. Threat: the owner must be able to stop every request instantly,
// including from a second shell while an agent is busy.
func cmdLock() error {
	return lockWithWriter(os.Stdout)
}

// lockWithWriter writes the lock file and prints the locked line and the
// report-and-revoke checklist to w. Split from cmdLock so tests capture the
// output without swapping os.Stdout.
func lockWithWriter(w io.Writer) error {
	p, err := getPaths()
	if err != nil {
		return err
	}
	if _, err := os.Stat(p.dir); errors.Is(err, os.ErrNotExist) {
		// The home is created here, so make it private: 0700 on Unix, a private
		// DACL on Windows (decision D3).
		if err := fsutil.EnsurePrivateDir(p.dir); err != nil {
			return err
		}
	}
	if err := writeLockFile(p.lock); err != nil {
		return err
	}
	fmt.Fprintln(w, "keybroker is locked. The broker refuses every request with 423 until you run `keybroker unlock` with the vault passphrase.")
	return printLockChecklist(w, p)
}

// writeLockFile creates the lock file unless a parsable one already exists,
// so running `lock` again keeps the same id (AC1). An unparsable lock file
// is replaced with a fresh id: the old file latches brokers with an empty
// id anyway (decision D4), and a fresh id lets `unlock` produce a proof.
func writeLockFile(path string) error {
	if _, err := broker.ReadLock(path); err == nil {
		return nil // already locked with a valid id; keep it
	}
	id, err := broker.NewLockID()
	if err != nil {
		return err
	}
	return broker.WriteLock(path, broker.LockRecord{ID: id, Created: broker.NowRFC3339()})
}

// printLockChecklist prints the report-and-revoke checklist (AC10): for
// each service in sorted order, its name, upstream host, the provider's key
// revocation page or a dashboard line for custom hosts, and the exact
// command that rotates the key with today's CLI. It never prints secrets,
// tokens or hashes: only names, hosts, URLs and commands.
func printLockChecklist(w io.Writer, p paths) error {
	cfg, err := config.Load(p.config)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(w, "\nNo services configured; nothing to revoke at a provider.")
			fmt.Fprintln(w, "\nWhen you are done investigating, run: keybroker unlock")
			return nil
		}
		return err
	}
	fmt.Fprintln(w, "\nReport and revoke checklist:")
	if len(cfg.Services) == 0 {
		fmt.Fprintln(w, "  No services configured; nothing to revoke at a provider.")
	}
	for _, name := range cfg.Names() {
		s := cfg.Services[name]
		host := upstreamHost(s.Upstream)
		fmt.Fprintf(w, "\n  %s (upstream %s)\n", name, host)
		if link, ok := revokeLinks[name]; ok && s.Upstream == config.Presets()[name].Upstream {
			fmt.Fprintf(w, "    Revoke the key: %s\n", link)
		} else {
			fmt.Fprintf(w, "    Revoke it in the dashboard of %s\n", host)
		}
		fmt.Fprintf(w, "    Then rotate it here: keybroker add %s --replace\n", name)
	}
	fmt.Fprintln(w, "\nSee what ran while you were exposed:")
	fmt.Fprintln(w, "  keybroker verify-audit --show")
	fmt.Fprintln(w, "\nLast step, once you have rotated what you must:")
	fmt.Fprintln(w, "  keybroker unlock")
	return nil
}

// upstreamHost extracts the host from a service upstream for the checklist.
// An unparsable upstream (config.Validate rejects those, so this is only
// reachable with a hand-edited config) prints as-is, never dropped.
func upstreamHost(upstream string) string {
	u, err := url.Parse(upstream)
	if err != nil || u.Host == "" {
		return upstream
	}
	return u.Host
}

// cmdUnlock removes the lock by proving the vault passphrase is known: the
// proof MAC is keyed with the vault's audit key, which only the passphrase
// unlocks. It removes the lock file, then writes the proof, whether or not
// a broker is running (decision D8): a running broker clears its latch when
// the proof appears, and a broker started later simply starts unlocked.
// Removing the lock file first keeps a request that lands between the two
// writes from making the broker re-latch with no proof left to clear it.
//
// KB-012 adds one branch: when the control socket answers "sealed", the
// broker is waiting for the passphrase itself. This command then sends the
// passphrase over the socket (one prompt), and when the panic lock is also
// on, says so and finishes with the proof flow in the same run.
func cmdUnlock() error {
	p, err := getPaths()
	if err != nil {
		return err
	}
	return unlockWithWriter(p, os.Stdout, prompt.Hidden)
}

// unlockWithWriter is cmdUnlock split for tests: w receives the output and
// ask supplies the passphrase (the real one is prompt.Hidden). The sealed
// branch (KB-012) sends the passphrase over the control socket; the
// KB-009 proof flow is unchanged otherwise.
func unlockWithWriter(p paths, w io.Writer, ask func(string) (string, error)) error {
	// Probe the control socket before anything else. A missing socket or a
	// non-sealed answer keeps the KB-009 proof flow unchanged; "sealed"
	// takes the socket path.
	if state, err := socketState(p.sock); err == nil && state == "sealed" {
		return unlockSealedBroker(p, w, ask)
	}
	// Check the lock before prompting: no passphrase prompt when there is
	// nothing to unlock, and a corrupted lock file fails with instructions
	// instead of a wasted prompt.
	if _, err := broker.ReadLock(p.lock); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(w, "keybroker is not locked.")
			return nil
		}
		return fmt.Errorf("%w; a locked broker stays locked until it restarts. Delete the file (%s), then run `keybroker run`", err, p.lock)
	}
	fmt.Fprint(os.Stderr, "Vault passphrase: ")
	pass, err := ask("")
	if err != nil {
		return err
	}
	return writeUnlockProofW(p, w, pass)
}

// unlockSealedBroker unseals a sealed broker over the control socket and,
// when the panic lock is also on, clears it with the proof flow using the
// same passphrase: one prompt for the whole command run.
func unlockSealedBroker(p paths, w io.Writer, ask func(string) (string, error)) error {
	locked := false
	if _, err := broker.ReadLock(p.lock); err == nil {
		locked = true
	}
	fmt.Fprint(os.Stderr, "Vault passphrase: ")
	pass, err := ask("")
	if err != nil {
		return err
	}
	resp, err := control.Send(p.sock, control.Request{Op: control.OpUnlock, Passphrase: pass})
	if err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	fmt.Fprintln(w, "Broker unsealed. It serves requests now.")
	if !locked {
		return nil
	}
	fmt.Fprintln(w, "The panic lock is still on: requests stay refused with 423 until the proof below clears it.")
	return writeUnlockProofW(p, w, pass)
}

// socketState asks the broker's status over the control socket. An error
// means no sealed broker is answering; the caller falls back to the
// KB-009 proof flow.
func socketState(sock string) (string, error) {
	resp, err := control.Send(sock, control.Request{Op: control.OpStatus})
	if err != nil {
		return "", err
	}
	if !resp.OK {
		return "", errors.New(resp.Error)
	}
	return resp.State, nil
}

// writeUnlockProof verifies the passphrase against the vault and, on
// success, removes <home>/lock and then writes <home>/unlock with a MAC
// over the lock id. Nothing is written before the passphrase checks out, so
// a wrong passphrase leaves every file untouched (AC6). The lock file goes
// first on purpose: with the proof written first, a broker request landing
// between the two writes consumes the proof and re-latches on the still
// present lock file, leaving the broker locked with no proof to clear it.
// With the lock file gone first, the worst failure is a latched broker that
// a `keybroker run` restart clears. Split from cmdUnlock so tests call it
// directly instead of swapping stdin (like mintAgentToken).
func writeUnlockProof(p paths, pass string) error {
	return writeUnlockProofW(p, os.Stdout, pass)
}

// writeUnlockProofW is writeUnlockProof with an injectable writer so the
// sealed-unlock path can print through the test's buffer.
func writeUnlockProofW(p paths, w io.Writer, pass string) error {
	rec, err := broker.ReadLock(p.lock)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(w, "keybroker is not locked.")
			return nil
		}
		return fmt.Errorf("%w; a locked broker stays locked until it restarts. Delete the file (%s), then run `keybroker run`", err, p.lock)
	}
	v, err := vault.Unlock(p.vault, pass)
	if err != nil {
		if errors.Is(err, vault.ErrWrongPassphrase) {
			return errors.New("wrong passphrase; nothing was written and the broker stays locked")
		}
		return err
	}
	defer v.Close()
	if err := os.Remove(p.lock); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove lock file: %w (nothing was written; the broker stays locked)", err)
	}
	proof := broker.UnlockRecord{ID: rec.ID, MAC: broker.UnlockMAC(v.Data.AuditKey, rec.ID)}
	if err := broker.WriteUnlock(p.unlock, proof); err != nil {
		return fmt.Errorf("write unlock proof: %w; the lock file is already removed, so restart the broker with `keybroker run` to clear the lock", err)
	}
	fmt.Fprintln(w, "keybroker unlocked. A running broker picks this up on its next request.")
	return nil
}
