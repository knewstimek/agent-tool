package agentmsg

import (
	"os"
	"path/filepath"
	"strings"
)

// runningProcesses skips processes this user may not read, such as other users' ones.
func runningProcesses(name string) ([]process, error) {
	paths, err := filepath.Glob("/proc/[0-9]*/cmdline")
	if err != nil {
		return nil, err
	}
	var found []process
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		args := strings.Split(strings.TrimSuffix(string(data), "\x00"), "\x00")
		if filepath.Base(args[0]) != name {
			continue
		}
		if dir, err := os.Readlink(filepath.Join(filepath.Dir(path), "cwd")); err == nil {
			found = append(found, process{args: args, dir: dir})
		}
	}
	return found, nil
}
