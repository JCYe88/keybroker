package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"
	"unicode/utf8"

	"keybroker/internal/audit"
)

// showAuditLog prints the audit entries as an aligned table, one row per
// entry, followed by a status line. Only entries that pass every chain
// check are printed (audit.Walk guarantees this), so a forged line never
// appears here as if it were a real decision. It never prints the prev or
// mac fields. A missing log prints "No audit log yet." and returns nil. A
// broken chain prints the rows that verified, flushes the table and returns
// the FAILED error for main to report.
func showAuditLog(w io.Writer, path string, key []byte, loc *time.Location) error {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(w, "No audit log yet.")
			return nil
		}
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIME\tSERVICE\tMETHOD\tPATH\tDECISION\tBROKER\tUPSTREAM\tREASON")
	n, err := audit.Walk(path, key, func(e audit.Entry) error {
		fmt.Fprintln(tw, auditRow(e, loc))
		return nil
	})
	if flushErr := tw.Flush(); err == nil {
		err = flushErr
	}
	if err != nil {
		return fmt.Errorf("audit log FAILED after %d good entries: %w", n, err)
	}
	fmt.Fprintf(w, "Audit log OK: %d entries, chain intact.\n", n)
	return nil
}

// auditRow renders one entry as tab-separated table cells. "status" in an
// audit entry means two different things: for decision "allow" it is the
// upstream's HTTP status passed through, so it prints under UPSTREAM and
// BROKER is "-"; for decision "deny" keybroker itself returned that code
// without contacting the upstream, so it prints under BROKER and UPSTREAM
// is "-". A status of 0 means no status was recorded and prints "-" in
// whichever column applies.
func auditRow(e audit.Entry, loc *time.Location) string {
	cells := []string{
		strconv.FormatInt(e.Seq, 10),
		formatAuditTime(e.Time, loc),
		escapeAuditField(e.Service),
		escapeAuditField(e.Method),
		truncateEscaped(escapeAuditField(e.Path), 60),
		escapeAuditField(e.Decision),
		"-",
		"-",
		"-",
	}
	if e.Decision == "deny" {
		cells[6] = statusCell(e.Status)
	} else {
		cells[7] = statusCell(e.Status)
	}
	if e.Reason != "" {
		cells[8] = escapeAuditField(e.Reason)
	}
	return strings.Join(cells, "\t")
}

func statusCell(status int) string {
	if status == 0 {
		return "-"
	}
	return strconv.Itoa(status)
}

// formatAuditTime converts the stored RFC 3339 timestamp into loc. A value
// that does not parse prints as its escaped raw text, so a corrupt field
// cannot break the table layout.
func formatAuditTime(stored string, loc *time.Location) string {
	if t, err := time.Parse(time.RFC3339Nano, stored); err == nil {
		return t.In(loc).Format("2006-01-02 15:04:05 MST")
	}
	return escapeAuditField(stored)
}

// escapeAuditField makes an audit field safe to print in a terminal. The
// path and reason come from the agent's request: %1B decodes into
// r.URL.Path, so printing a field raw lets an agent send terminal escape
// sequences (OSC 52, for example, writes the clipboard) or make a path
// display reversed with an override character. The helper replaces every
// rune unicode.IsPrint rejects (C0/C1 controls, tab, CR, LF and format
// characters such as U+202E) with a Go-style escape (\x1b, \u202e) and
// every invalid UTF-8 byte with \xNN. The HMAC chain proves a line was not
// edited; it does not prove the line is safe to print.
func escapeAuditField(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		if !unicode.IsPrint(r) {
			q := strconv.Quote(string(r))  // double-quoted Go literal, e.g. "\x1b"
			b.WriteString(q[1 : len(q)-1]) // keep the escape, drop the quotes
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// truncateEscapedShort cuts an already-escaped string (valid UTF-8) so the
// result is at most maxRunes runes and, when it was cut, ends with "…". It
// never splits an escape sequence: if the cut would land inside a \-escape
// such as \x1b or \u202e, it backs up to the start of that escape and
// drops it.
func truncateEscaped(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	rs := []rune(s)
	// inside[i] marks runes that belong to a \-escape starting at some
	// earlier backslash, so a cut there would split it.
	inside := make([]bool, len(rs))
	for i := 0; i < len(rs); {
		if rs[i] != '\\' {
			i++
			continue
		}
		inside[i] = true
		j := i + 1
		if j >= len(rs) {
			break
		}
		inside[j] = true // the character (or letter) right after the backslash
		var digits int
		switch rs[j] {
		case 'x':
			digits = 2
		case 'u':
			digits = 4
		case 'U':
			digits = 8
		}
		for k := 0; k < digits && j+1 < len(rs); k++ {
			j++
			inside[j] = true
		}
		i = j + 1
	}
	cut := maxRunes - 1 // leave room for the "…"
	for cut > 0 && (inside[cut-1] || rs[cut-1] == '\\') {
		cut--
	}
	return string(rs[:cut]) + "…"
}
