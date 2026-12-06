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
		return fmt.Errorf("read audit log: %w", err)
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIME\tSERVICE\tAGENT\tMETHOD\tPATH\tDECISION\tBROKER\tUPSTREAM\tREASON\tCOST")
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
// audit entry means two different things: for decisions "allow" (an old log
// written before KB-006, where the status was the upstream's answer) and
// "upstream" (KB-006 onward, the upstream's answer after an allow) it prints
// under UPSTREAM and BROKER is "-". Every other decision value ("deny" today,
// "decoy" once KB-007 lands) is keybroker's own verdict, answered without
// contacting the upstream, so the status prints under BROKER and UPSTREAM is
// "-". A status of 0 means no status was recorded and prints "-" in
// whichever column applies. The COST column shows the request's price in
// dollars with 6 decimals when the entry carries cost_micro_usd (KB-010),
// and "-" when it does not.
func auditRow(e audit.Entry, loc *time.Location) string {
	agent := escapeAuditField(e.Agent)
	if agent == "" {
		agent = "-" // entries written before a token matched, or before KB-008
	}
	cells := []string{
		strconv.FormatInt(e.Seq, 10),
		formatAuditTime(e.Time, loc),
		escapeAuditField(e.Service),
		agent,
		escapeAuditField(e.Method),
		truncateEscaped(escapeAuditField(e.Path), 60),
		escapeAuditField(e.Decision),
		"-",
		"-",
		"-",
		formatCostMicro(e.CostMicroUSD),
	}
	if e.Decision == "allow" || e.Decision == "upstream" {
		cells[8] = statusCell(e.Status)
	} else {
		cells[7] = statusCell(e.Status)
	}
	if e.Reason != "" {
		cells[9] = escapeAuditField(e.Reason)
	}
	return strings.Join(cells, "\t")
}

// formatCostMicro renders micro-dollars as dollars with 6 decimals
// ("$0.002500"). The cost is a non-negative integer count, so the
// rendering is integer arithmetic: no float ever touches money.
func formatCostMicro(micro int64) string {
	if micro == 0 {
		return "-" // no cost recorded: an old entry, or a request that was never priced
	}
	return fmt.Sprintf("$%d.%06d", micro/1_000_000, micro%1_000_000)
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
// characters such as U+202E) with a Go-style escape (\x1b, \u202e), every
// invalid UTF-8 byte with \xNN, and every literal backslash with "\\". The
// doubling is what makes the output unambiguous: every backslash in it
// starts an escape, so a path carrying the literal text \x1b prints as
// \\x1b and can never be mistaken for a real ESC byte. The HMAC chain
// proves a line was not edited; it does not prove the line is safe to print.
func escapeAuditField(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size <= 1 {
			fmt.Fprintf(&b, "\\x%02x", s[i])
			i++
			continue
		}
		if !unicode.IsPrint(r) || r == '\\' {
			q := strconv.Quote(string(r))  // double-quoted Go literal, e.g. "\x1b", "\\"
			b.WriteString(q[1 : len(q)-1]) // keep the escape, drop the quotes
		} else {
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// truncateEscaped cuts an already-escaped string (valid UTF-8) so the
// result is at most maxRunes runes and, when it was cut, ends with "…".
// It never splits an escape sequence. Since escapeAuditField doubles every
// backslash, every backslash starts exactly one escape (\\, \a, \t, \n,
// \r, \xNN, \uNNNN, \UNNNNNNNN). If the cut lands inside an escape, it
// drops that one escape and keeps everything before it, including complete
// escapes that end before or exactly at the cut.
func truncateEscaped(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	rs := []rune(s)
	// startOf[i] is the index of the backslash that starts the escape rune i
	// belongs to, or -1 when i is not inside an escape.
	startOf := make([]int, len(rs))
	for i := range startOf {
		startOf[i] = -1
	}
	for i := 0; i < len(rs); {
		if rs[i] != '\\' {
			i++
			continue
		}
		startOf[i] = i
		j := i + 1
		if j >= len(rs) {
			break
		}
		startOf[j] = i // the character (or letter) right after the backslash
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
			startOf[j] = i
		}
		i = j + 1
	}
	cut := maxRunes - 1 // leave room for the "…"
	// An escape straddles the cut when rune cut belongs to an escape whose
	// backslash is before the cut; move the cut to that backslash and drop
	// the whole escape. An escape starting exactly at the cut is already
	// gone. Complete escapes ending at or before the cut survive.
	for cut > 0 && startOf[cut] >= 0 && startOf[cut] < cut {
		cut = startOf[cut]
	}
	return string(rs[:cut]) + "…"
}
