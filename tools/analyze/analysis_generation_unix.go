//go:build linux || darwin || freebsd

package analyze

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func resultGeneration(path string) string {
	var info unix.Stat_t
	if unix.Stat(path, &info) != nil {
		return ""
	}
	return fmt.Sprintf("%x:%x:%x:%x", info.Dev, info.Ino, info.Ctim.Sec, info.Ctim.Nsec)
}
