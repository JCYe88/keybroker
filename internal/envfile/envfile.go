// Package envfile rewrites .env files so real keys are replaced by phantom tokens.
package envfile

import (
	"strings"
)

// Line is one parsed line of a .env file.
type Line struct {
	Raw    string
	Key    string // empty for comments and blank lines
	Value  string
	Export bool
}

// Parse splits a .env file into lines, keeping comments and order intact.
func Parse(content string) []Line {
	var out []Line
	for _, raw := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		l := Line{Raw: raw}
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			out = append(out, l)
			continue
		}
		if strings.HasPrefix(trim, "export ") {
			l.Export = true
			trim = strings.TrimSpace(strings.TrimPrefix(trim, "export "))
		}
		k, v, ok := strings.Cut(trim, "=")
		if !ok {
			out = append(out, l)
			continue
		}
		l.Key = strings.TrimSpace(k)
		l.Value = unquote(strings.TrimSpace(v))
		out = append(out, l)
	}
	return out
}

// Render turns lines back into file content.
func Render(lines []Line) string {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l.Raw)
		b.WriteByte('\n')
	}
	return b.String()
}

// Set replaces a key's value in place, or appends it if missing.
func Set(lines []Line, key, value string) []Line {
	for i, l := range lines {
		if l.Key == key {
			prefix := ""
			if l.Export {
				prefix = "export "
			}
			lines[i] = Line{Raw: prefix + key + "=" + value, Key: key, Value: value, Export: l.Export}
			return lines
		}
	}
	return append(lines, Line{Raw: key + "=" + value, Key: key, Value: value})
}

// Has reports whether key is present.
func Has(lines []Line, key string) bool {
	for _, l := range lines {
		if l.Key == key {
			return true
		}
	}
	return false
}

func unquote(v string) string {
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	// Strip an inline comment on unquoted values: KEY=value # note
	if i := strings.Index(v, " #"); i >= 0 {
		return strings.TrimSpace(v[:i])
	}
	return v
}
