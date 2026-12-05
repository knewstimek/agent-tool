//go:build !windows

package memtool

import (
	"context"
	"fmt"
	"time"
)

func waitOpen(context.Context, string, time.Duration, time.Duration, int) ([]*scanSession, error) {
	return nil, fmt.Errorf("wait_open is only supported on Windows")
}
