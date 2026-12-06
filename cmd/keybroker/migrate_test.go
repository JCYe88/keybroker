package main

import (
	"strings"
	"testing"

	"keybroker/internal/envfile"
)

func TestPlanMigrate(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		content  string   // fake .env content; values are fakes only
		wantMove []string // keys expected to move
		wantSkip []struct {
			key       string
			wantInMsg []string // substrings the skip message must contain
			notInMsg  []string // substrings the skip message must not contain
		}
	}{
		{
			name:     "missing base URL moves and adds a base URL line",
			file:     ".env",
			content:  "OPENAI_API_KEY=sk-EXAMPLE-0000\n",
			wantMove: []string{"OPENAI_API_KEY"},
		},
		{
			name: "default base URL with path moves and gets rewritten",
			file: ".env",
			// The rewrite itself is checked in
			// TestApplyMigratePlanRendersSkippedLinesUnchanged.
			content:  "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com/v1\n",
			wantMove: []string{"OPENAI_API_KEY"},
		},
		{
			name:     "default host uppercase with port 443 moves",
			file:     ".env",
			content:  "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://API.OpenAI.com:443/v1\n",
			wantMove: []string{"OPENAI_API_KEY"},
		},
		{
			name:    "custom https host skips and names the host and the add command",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.eigansys.com/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"api.eigansys.com", "api.openai.com", "still in .env", "keybroker add openai --upstream https://api.eigansys.com"},
					notInMsg:  []string{"/v1", "sk-EXAMPLE-0000"},
				},
			},
		},
		{
			name:    "http scheme skips with https-only reason",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=http://localhost:4000\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"https", "still in .env"},
					notInMsg:  []string{"localhost", "4000", "sk-EXAMPLE-0000"},
				},
			},
		},
		{
			name:    "empty base URL skips",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{key: "OPENAI_API_KEY", wantInMsg: []string{"not a valid https URL", "still in .env"}},
			},
		},
		{
			name:    "suffix look-alike host skips",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com.evil.example/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"api.openai.com.evil.example"},
					notInMsg:  []string{"/v1"},
				},
			},
		},
		{
			name:    "user info in URL skips without echoing it",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com@evil.example/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"not a valid https URL"},
					notInMsg:  []string{"api.openai.com@", "evil.example", "api.openai.com", "/v1"},
				},
			},
		},
		{
			name:    "variable reference skips without echoing the value",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=${LITELLM_URL}/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"not a valid https URL"},
					notInMsg:  []string{"LITELLM", "${", "/v1"},
				},
			},
		},
		{
			name:    "control character in value skips without echoing it",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com\x1b/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"not a valid https URL"},
					notInMsg:  []string{"\x1b", "api.openai.com"},
				},
			},
		},
		{
			name:    "percent-encoded control character in host skips without echoing it",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://evil%c2%9b31m.example/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"not a valid https URL"},
					notInMsg:  []string{"\u009b", "evil", "%c2%9b"},
				},
			},
		},
		{
			name:    "bidi override in value skips without echoing it",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://evil.example\u202e/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"not a valid https URL"},
					notInMsg:  []string{"\u202e", "evil"},
				},
			},
		},
		{
			name:    "base URL defined twice with different hosts skips",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com\nOPENAI_BASE_URL=https://proxy.example\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"defined 2 times"},
					notInMsg:  []string{"proxy.example", "api.openai.com"},
				},
			},
		},
		{
			name:    "base URL defined twice with identical values skips",
			file:    ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com/v1\nOPENAI_BASE_URL=https://api.openai.com/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"defined 2 times"},
				},
			},
		},
		{
			name:    "anthropic custom base URL skips",
			file:    ".env",
			content: "ANTHROPIC_API_KEY=sk-EXAMPLE-0001\nANTHROPIC_BASE_URL=https://proxy.example\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "ANTHROPIC_API_KEY",
					wantInMsg: []string{"proxy.example", "keybroker add anthropic --upstream https://proxy.example"},
					notInMsg:  []string{"sk-EXAMPLE-0001"},
				},
			},
		},
		{
			name:     "github token moves with no base URL variable",
			file:     ".env",
			content:  "GITHUB_TOKEN=ghp_EXAMPLE0000\n",
			wantMove: []string{"GITHUB_TOKEN"},
		},
		{
			name:    "skip message names the file the user passed",
			file:    "config/app.env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.eigansys.com/v1\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"still in config/app.env"},
					notInMsg:  []string{"still in .env"},
				},
			},
		},
		{
			name: "mixed file moves openai and skips anthropic",
			file: ".env",
			content: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com/v1\n" +
				"ANTHROPIC_API_KEY=sk-EXAMPLE-0001\nANTHROPIC_BASE_URL=https://proxy.example\n",
			wantMove: []string{"OPENAI_API_KEY"},
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{key: "ANTHROPIC_API_KEY", wantInMsg: []string{"proxy.example"}},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := planMigrate(tc.file, envfile.Parse(tc.content))
			if len(plan.Moves) != len(tc.wantMove) {
				t.Fatalf("got %d moves %v, want %d %v", len(plan.Moves), plan.Moves, len(tc.wantMove), tc.wantMove)
			}
			for i, want := range tc.wantMove {
				if plan.Moves[i].Key != want {
					t.Errorf("move %d: got key %q, want %q", i, plan.Moves[i].Key, want)
				}
				if plan.Moves[i].Value == "" {
					t.Errorf("move %d: empty value", i)
				}
			}
			if len(plan.Skips) != len(tc.wantSkip) {
				t.Fatalf("got %d skips %v, want %d", len(plan.Skips), plan.Skips, len(tc.wantSkip))
			}
			for i, want := range tc.wantSkip {
				got := plan.Skips[i]
				if got.Key != want.key {
					t.Errorf("skip %d: got key %q, want %q", i, got.Key, want.key)
				}
				for _, sub := range want.wantInMsg {
					if !strings.Contains(got.Reason, sub) {
						t.Errorf("skip %d message %q missing %q", i, got.Reason, sub)
					}
				}
				for _, sub := range want.notInMsg {
					if strings.Contains(got.Reason, sub) {
						t.Errorf("skip %d message %q must not contain %q", i, got.Reason, sub)
					}
				}
			}
		})
	}
}

func TestApplyMigratePlanRendersSkippedLinesUnchanged(t *testing.T) {
	input := "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com/v1\nANTHROPIC_API_KEY=sk-EXAMPLE-0001\nANTHROPIC_BASE_URL=https://proxy.example\nGITHUB_TOKEN=ghp_EXAMPLE0000\n# keep me\n"
	lines := envfile.Parse(input)
	plan := planMigrate(".env", lines)

	tokens := map[string]string{"openai": "kb_EXAMPLE_openai", "github": "kb_EXAMPLE_github"}
	brokerURLs := map[string]string{"openai": "http://127.0.0.1:8787/s/openai/v1", "github": "http://127.0.0.1:8787/s/github"}
	out := envfile.Render(applyMigratePlan(lines, plan.Moves, tokens, brokerURLs))

	want := "OPENAI_API_KEY=kb_EXAMPLE_openai\n" +
		"OPENAI_BASE_URL=http://127.0.0.1:8787/s/openai/v1\n" +
		"ANTHROPIC_API_KEY=sk-EXAMPLE-0001\n" +
		"ANTHROPIC_BASE_URL=https://proxy.example\n" +
		"GITHUB_TOKEN=kb_EXAMPLE_github\n" +
		"# keep me\n"
	if out != want {
		t.Errorf("rendered output:\n%s\nwant:\n%s", out, want)
	}
}

func TestApplyMigratePlanAppendsBaseURLWhenMissing(t *testing.T) {
	input := "OPENAI_API_KEY=sk-EXAMPLE-0000\n"
	lines := envfile.Parse(input)
	plan := planMigrate(".env", lines)
	if len(plan.Moves) != 1 || plan.Moves[0].RewritesBaseURL {
		t.Fatalf("got moves %v, want one move with RewritesBaseURL=false", plan.Moves)
	}

	tokens := map[string]string{"openai": "kb_EXAMPLE_openai"}
	brokerURLs := map[string]string{"openai": "http://127.0.0.1:8787/s/openai/v1"}
	out := envfile.Render(applyMigratePlan(lines, plan.Moves, tokens, brokerURLs))

	want := "OPENAI_API_KEY=kb_EXAMPLE_openai\nOPENAI_BASE_URL=http://127.0.0.1:8787/s/openai/v1\n"
	if out != want {
		t.Errorf("rendered output:\n%s\nwant:\n%s", out, want)
	}
}
