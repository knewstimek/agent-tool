package agentmsg

import (
	"context"
	"encoding/binary"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// runningProcesses skips processes this user may not read, such as other users' ones.
func runningProcesses(name string) ([]process, error) {
	all, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	args := map[string][]string{}
	var pids []string
	for _, p := range all {
		// The kernel keeps 16 bytes of the name, so it only narrows the search.
		short := unix.ByteSliceToString(p.Proc.P_comm[:])
		if short == "" || !strings.HasPrefix(name, short) {
			continue
		}
		if a := processArgs(int(p.Proc.P_pid)); len(a) > 0 && filepath.Base(a[0]) == name {
			pid := strconv.Itoa(int(p.Proc.P_pid))
			args[pid] = a
			pids = append(pids, pid)
		}
	}
	if len(pids) == 0 {
		return nil, nil
	}
	// Only libproc returns the working directory, which needs cgo. lsof is part of macOS.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/lsof", "-a", "-d", "cwd", "-p", strings.Join(pids, ","), "-Fpn").Output()
	if len(out) == 0 && err != nil { // it also fails when one of the processes has just exited
		return nil, err
	}
	var found []process
	pid := ""
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSuffix(line, "\n")
		if rest, ok := strings.CutPrefix(line, "p"); ok {
			pid = rest
		} else if dir, ok := strings.CutPrefix(line, "n"); ok {
			found = append(found, process{args: args[pid], dir: dir})
		}
	}
	return found, nil
}

// processArgs parses kern.procargs2: argc, the executable path, NUL padding, then the arguments.
func processArgs(pid int) []string {
	data, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(data) < 4 {
		return nil
	}
	count := int(binary.LittleEndian.Uint32(data))
	_, rest, _ := strings.Cut(string(data[4:]), "\x00")
	args := strings.Split(strings.TrimLeft(rest, "\x00"), "\x00")
	return args[:min(count, len(args))]
}
