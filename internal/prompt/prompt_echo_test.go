package prompt

import (
	"errors"
	"testing"
)

// fakeConsole is an in-memory consoleMode for tests. It records every mode it
// was asked to set so the test can prove echo was cleared and then restored.
type fakeConsole struct {
	mode    uint32
	getErr  error
	setErrs []error // one error per successive SetMode call; nil entry = succeed
	setN    int
	sets    []uint32
}

func (f *fakeConsole) GetMode() (uint32, error) {
	if f.getErr != nil {
		return 0, f.getErr
	}
	return f.mode, nil
}

func (f *fakeConsole) SetMode(mode uint32) error {
	f.sets = append(f.sets, mode)
	var err error
	if f.setN < len(f.setErrs) {
		err = f.setErrs[f.setN]
	}
	f.setN++
	return err
}

const testMode = 0x0005 // ENABLE_PROCESSED_INPUT | ENABLE_ECHO_INPUT

// TestHideEchoClearsAndRestores is AC5: clearing echo removes ENABLE_ECHO_INPUT
// and the returned restore puts the original mode back.
func TestHideEchoClearsAndRestores(t *testing.T) {
	c := &fakeConsole{mode: testMode}
	restore, visible, err := hideEcho(c)
	if err != nil {
		t.Fatalf("hideEcho: %v", err)
	}
	if visible {
		t.Fatal("hideEcho reported visible=true although echo was cleared")
	}
	if len(c.sets) != 1 || c.sets[0] != testMode&^echoBit {
		t.Fatalf("SetMode calls = %v, want [%#o]", c.sets, testMode&^echoBit)
	}
	restore()
	if len(c.sets) != 2 || c.sets[1] != testMode {
		t.Fatalf("after restore SetMode calls = %v, want last %#o", c.sets, testMode)
	}
}

// TestHideEchoReadFailureRestores is AC5: when the read fails the previous mode
// is still restored. withHiddenInput defers the restore before reading, so a
// read error must not leave the console with echo off.
func TestHideEchoReadFailureRestores(t *testing.T) {
	c := &fakeConsole{mode: testMode}
	readErr := errors.New("read failed")
	line, visible, err := withHiddenInput(c, func() (string, error) { return "", readErr }, nil)
	if !errors.Is(err, readErr) {
		t.Fatalf("err = %v, want %v", err, readErr)
	}
	if line != "" {
		t.Fatalf("line = %q, want empty", line)
	}
	if visible {
		t.Fatal("visible = true, want false (echo was cleared)")
	}
	// The restore must have run despite the read error: the last SetMode is the
	// original mode.
	if len(c.sets) < 2 || c.sets[len(c.sets)-1] != testMode {
		t.Fatalf("mode not restored after read error; SetMode calls = %v", c.sets)
	}
}

// TestHideEchoGetFailureLeadsToVisibleRead proves the fail-visible path: when
// the mode cannot be read, echo is not cleared, the input is read in the clear,
// and the caller is told it is visible (so it prints the warning).
func TestHideEchoGetFailureLeadsToVisibleRead(t *testing.T) {
	c := &fakeConsole{mode: testMode, getErr: errors.New("no console")}
	line, visible, err := withHiddenInput(c, func() (string, error) { return "typed", nil }, nil)
	if err != nil {
		t.Fatalf("withHiddenInput: %v", err)
	}
	if line != "typed" {
		t.Fatalf("line = %q, want typed", line)
	}
	if !visible {
		t.Fatal("visible = false, want true (echo could not be cleared)")
	}
	// No mode was changed: GetMode failed before any SetMode.
	if len(c.sets) != 0 {
		t.Fatalf("SetMode called %v, want none when GetMode fails", c.sets)
	}
}

// TestHideEchoClearFailureLeadsToVisibleRead proves the other fail-visible
// path: the mode is read but echo cannot be cleared, so the input is read in
// the clear and reported visible, and no restore is needed.
func TestHideEchoClearFailureLeadsToVisibleRead(t *testing.T) {
	c := &fakeConsole{mode: testMode, setErrs: []error{errors.New("set failed")}}
	_, visible, err := withHiddenInput(c, func() (string, error) { return "typed", nil }, nil)
	if err != nil {
		t.Fatalf("withHiddenInput: %v", err)
	}
	if !visible {
		t.Fatal("visible = false, want true (echo could not be cleared)")
	}
}
