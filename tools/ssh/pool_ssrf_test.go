package ssh

import (
	"strings"
	"testing"

	"agent-tool/common"
)

func TestGetClientContextAppliesSSRFPolicy(t *testing.T) {
	if _, _, err := GetClientContext(t.Context(), SSHInput{Host: "169.254.169.254", User: "test", Password: "fixture", HostKeyCheck: "none"}); err == nil || !strings.Contains(err.Error(), "cloud metadata") {
		t.Fatalf("cloud metadata host was not blocked: %v", err)
	}
	old := common.GetAllowSSHPrivate()
	common.SetAllowSSHPrivate(false)
	t.Cleanup(func() { common.SetAllowSSHPrivate(old) })
	if _, _, err := GetClientContext(t.Context(), SSHInput{Host: "127.0.0.1", User: "test", Password: "fixture", HostKeyCheck: "none"}); err == nil || !strings.Contains(err.Error(), "private/internal") {
		t.Fatalf("private host was not blocked: %v", err)
	}
}
