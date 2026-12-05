package envfile

import "testing"

func TestParseSetRender(t *testing.T) {
	in := "# my app\nexport OPENAI_API_KEY=\"sk-abc\"\nDEBUG=1 # inline\n\nGITHUB_TOKEN=ghp_x\n"
	lines := Parse(in)
	vals := map[string]string{}
	for _, l := range lines {
		if l.Key != "" {
			vals[l.Key] = l.Value
		}
	}
	if vals["OPENAI_API_KEY"] != "sk-abc" || vals["DEBUG"] != "1" || vals["GITHUB_TOKEN"] != "ghp_x" {
		t.Fatalf("parse: %v", vals)
	}
	lines = Set(lines, "OPENAI_API_KEY", "kb_phantom")
	lines = Set(lines, "OPENAI_BASE_URL", "http://127.0.0.1:8787/s/openai/v1")
	want := "# my app\nexport OPENAI_API_KEY=kb_phantom\nDEBUG=1 # inline\n\nGITHUB_TOKEN=ghp_x\nOPENAI_BASE_URL=http://127.0.0.1:8787/s/openai/v1\n"
	if got := Render(lines); got != want {
		t.Fatalf("render:\n%s\nwant:\n%s", got, want)
	}
}
