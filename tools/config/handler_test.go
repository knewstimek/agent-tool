package config

import (
	"context"
	"strings"
	"testing"
	"time"

	"agent-tool/tools/ssh"
)

func intPtr(v int) *int { return &v }

func TestSSHIdleTimeoutSetting(t *testing.T) {
	t.Cleanup(func() { ssh.SetIdleTimeout(0) })
	ctx := context.Background()

	res, _, _ := Handle(ctx, nil, ConfigInput{SSHIdleTimeoutSec: intPtr(-1)})
	if !res.IsError || ssh.IdleTimeout() != 0 {
		t.Fatalf("negative ssh_idle_timeout_sec was accepted: isError=%v timeout=%v", res.IsError, ssh.IdleTimeout())
	}

	res, _, _ = Handle(ctx, nil, ConfigInput{SSHIdleTimeoutSec: intPtr(1800)})
	if res.IsError || ssh.IdleTimeout() != 30*time.Minute {
		t.Fatalf("ssh_idle_timeout_sec 1800 was not applied: isError=%v timeout=%v", res.IsError, ssh.IdleTimeout())
	}

	_, out, _ := Handle(ctx, nil, ConfigInput{})
	if !strings.Contains(out.Result, "ssh_idle_timeout_sec: 1800") {
		t.Fatalf("current configuration does not show the idle timeout: %q", out.Result)
	}
}
