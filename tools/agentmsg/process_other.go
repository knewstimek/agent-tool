//go:build !windows

package agentmsg

import (
	"os/exec"
	"syscall"
)

func hideWindow(*exec.Cmd) {}

func processAlive(pid int) bool {
	return pid > 0 && syscall.Kill(pid, 0) == nil
}
