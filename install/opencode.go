package install

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/tailscale/hujson"
)

func openCodePath(home string) string {
	base := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(base) {
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "opencode")
	plain := filepath.Join(dir, "opencode.json")
	if _, err := os.Stat(plain); !os.IsNotExist(err) {
		return plain
	}
	jsonc := filepath.Join(dir, "opencode.jsonc")
	if _, err := os.Stat(jsonc); !os.IsNotExist(err) {
		return jsonc
	}
	return plain
}

// An empty executable removes the registration.
func updateOpenCode(path, exe string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if exe == "" {
			return nil
		}
		data = []byte("{}\n")
	} else if err != nil {
		return err
	}
	doc, err := hujson.Parse(data)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	for _, ptr := range []string{"", "/mcp", "/mcp/servers"} {
		if v := doc.Find(ptr); v != nil {
			if v.Value.Kind() != '{' {
				return fmt.Errorf("%s: expected object at %s", path, ptr)
			}
		} else if exe != "" {
			if err := doc.Patch([]byte(fmt.Sprintf(`[{"op":"add","path":"%s","value":{}}]`, ptr))); err != nil {
				return err
			}
		}
	}
	const key = "/mcp/servers/agent-tool"
	entry := doc.Find(key)
	if entry != nil {
		kind := doc.Find(key + "/type")
		cmd := doc.Find(key + "/command")
		if kind == nil || kind.Value.Kind() != '"' || kind.Value.(hujson.Literal).String() != "local" || cmd == nil || cmd.Value.Kind() != '[' {
			return fmt.Errorf("%s: existing mcp.servers.agent-tool is not a local server with a command array", path)
		}
	}
	action := "Registered"
	if exe == "" {
		if entry == nil {
			return nil
		}
		if err := doc.Patch([]byte(`[{"op":"remove","path":"` + key + `"}]`)); err != nil {
			return err
		}
		action = "Unregistered"
	} else {
		if entry == nil {
			if err := doc.Patch([]byte(`[{"op":"add","path":"` + key + `","value":{"type":"local","command":[]}}]`)); err != nil {
				return err
			}
		}
		cmd := doc.Find(key + "/command")
		if first := doc.Find(key + "/command/0"); first != nil {
			first.Value = hujson.String(exe)
		} else {
			cmd.Value = &hujson.Array{Elements: []hujson.Value{{Value: hujson.String(exe)}}}
		}
	}
	out := doc.Pack()
	if bytes.Equal(data, out) {
		fmt.Printf("[OpenCode] Already registered: %s\n", path)
		return nil
	}
	if filepath.Ext(path) == ".json" && json.Valid(data) && !json.Valid(out) {
		return fmt.Errorf("invalid JSON after editing %s", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(path, out, 0600); err != nil {
		return err
	}
	fmt.Printf("[OpenCode] %s: %s\n", action, path)
	return nil
}
