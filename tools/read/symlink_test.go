package read

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestImageReadsRespectSymlinkPolicy(t *testing.T) {
	old := common.GetAllowSymlinks()
	common.SetAllowSymlinks(false)
	t.Cleanup(func() { common.SetAllowSymlinks(old) })

	root := t.TempDir()
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret-value"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"leak.svg", "leak.png"} {
		link := filepath.Join(root, name)
		if err := os.Symlink(secret, link); err != nil {
			t.Skipf("symlink creation is unavailable: %v", err)
		}
		res, _, err := Handle(t.Context(), nil, ReadInput{FilePath: link})
		text := ""
		if res != nil && len(res.Content) > 0 {
			if content, ok := res.Content[0].(*mcp.TextContent); ok {
				text = content.Text
			}
		}
		if err != nil || res == nil || !res.IsError || !strings.Contains(text, "symlink not allowed") {
			t.Errorf("%s: symlink target was read: result=%v text=%q err=%v", name, res, text, err)
		}
	}
}

func TestRegularSVGRead(t *testing.T) {
	real := filepath.Join(t.TempDir(), "real.svg")
	if err := os.WriteFile(real, []byte("<svg>ok</svg>"), 0600); err != nil {
		t.Fatal(err)
	}
	res, out, err := Handle(t.Context(), nil, ReadInput{FilePath: real})
	if err != nil || res == nil || res.IsError || !strings.Contains(out.Content, "<svg>ok</svg>") {
		t.Fatalf("real SVG was not returned: result=%v out=%q err=%v", res, out.Content, err)
	}
}
