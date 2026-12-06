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
		wantMove []string // keys expected to move
		wantSkip []struct {
			key       string
			wantInMsg []string // substrings the skip message must contain
			notInMsg  []string // substrings the skip message must not contain
		}
	}{
		{
			name:     "missing base URL moves and adds a base URL line",
			file:     "OPENAI_API_KEY=sk-EXAMPLE-0000\n",
			wantMove: []string{"OPENAI_API_KEY"},
		},
		{
			name: "default base URL with path moves and gets rewritten",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com/v1\n",
			// Move is decided here; applyMigratePlan rewrites the base URL line
			// (checked in TestApplyMigratePlanRendersSkippedLinesUnchanged).
			wantMove: []string{"OPENAI_API_KEY"},
		},
		{
			name:     "default host uppercase with port 443 moves",
			file:     "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://API.OpenAI.com:443/v1\n",
			wantMove: []string{"OPENAI_API_KEY"},
		},
		{
			name: "custom https host skips and names the host and the add command",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.eigansys.com/v1\n",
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
			name: "http scheme skips with https-only reason",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=http://localhost:4000\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{
					key:       "OPENAI_API_KEY",
					wantInMsg: []string{"https"},
					notInMsg:  []string{"localhost", "4000", "sk-EXAMPLE-0000"},
				},
			},
		},
		{
			name: "empty base URL skips",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=\n",
			wantSkip: []struct {
				key       string
				wantInMsg []string
				notInMsg  []string
			}{
				{key: "OPENAI_API_KEY", wantInMsg: []string{"not a valid https URL"}},
			},
		},
		{
			name: "suffix look-alike host skips",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com.evil.example/v1\n",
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
			name: "user info in URL skips without echoing it",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com@evil.example/v1\n",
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
			name: "variable reference skips without echoing the value",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=${LITELLM_URL}/v1\n",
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
			name: "control character in value skips without echoing it",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com\x1b/v1\n",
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
			name: "base URL defined twice with different hosts skips",
			file: "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com\nOPENAI_BASE_URL=https://proxy.example\n",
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
			name: "anthropic custom base URL skips",
			file: "ANTHROPIC_API_KEY=sk-EXAMPLE-0001\nANTHROPIC_BASE_URL=https://proxy.example\n",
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
			file:     "GITHUB_TOKEN=ghp_EXAMPLE0000\n",
			wantMove: []string{"GITHUB_TOKEN"},
		},
		{
			name:     "mixed file moves openai and skips anthropic",
			file:     "OPENAI_API_KEY=sk-EXAMPLE-0000\nOPENAI_BASE_URL=https://api.openai.com/v1\nANTHROPIC_API_KEY=sk-EXAMPLE-0001\nANTHROPIC_BASE_URL=https://proxy.example\n",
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
			plan := planMigrate(envfile.Parse(tc.file))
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
	plan := planMigrate(lines)

	tokens := map[string]string{"openai": "kb_EXAMPLE_openai", "github": "kb_EXAMPLE_github"}
	brokerURLs := map[string]string{"openai": "http://127.0.0.1:8787/s/openai/v1", "github": "http://127.0.0.1:8787/s/github"}
	out := envfile.Render(applyMigratePlan(lines, plan.Moves, tokens, brokerURLs))

	for _, want := range []string{
		"OPENAI_API_KEY=kb_EXAMPLE_openai",
		"OPENAI_BASE_URL=http://127.0.0.1:8787/s/openai/v1",
		"GITHUB_TOKEN=kb_EXAMPLE_github",
		"# keep me",
		// Skipped anthropic lines must survive byte-for-byte.
		"ANTHROPIC_API_KEY=sk-EXAMPLE-0001",
		"ANTHROPIC_BASE_URL=https://proxy.example",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q; got:\n%s", want, out)
		}
	}
	if strings.Contains(out, "https://api.openai.com/v1") {
		t.Errorf("default base URL line was not rewritten; got:\n%s", out)
	}
	if !strings.HasSuffix(out, "# keep me\n") {
		t.Errorf("comment line not preserved at end; got:\n%s", out)
	}
}
