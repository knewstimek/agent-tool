package sftp

import (
	"net"
	"os"
	"strings"
	"testing"

	gosftp "github.com/pkg/sftp"
)

func TestRecursiveRemoveRefusesSymlinkRoot(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	server := gosftp.NewRequestServer(serverConn, gosftp.InMemHandler())
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(); _ = server.Close() }()
	client, err := gosftp.NewClientPipe(clientConn, clientConn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = clientConn.Close(); _ = serverConn.Close(); <-done })

	if err := client.MkdirAll("/data/sub"); err != nil {
		t.Fatal(err)
	}
	if err := client.Symlink("/data", "/link"); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if info, err := client.Stat("/link"); err != nil || !info.IsDir() {
		t.Fatalf("symlink root did not resolve to a directory: %v %v", info, err)
	}
	if _, err := opRm(client, SFTPInput{RemotePath: "/link", Recursive: true}); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("recursive rm followed a symlink root: %v", err)
	}
	if _, err := client.Stat("/data/sub"); err != nil {
		t.Fatalf("symlink target was modified: %v", err)
	}
	if _, err := opRm(client, SFTPInput{RemotePath: "/data", Recursive: true}); err != nil {
		t.Fatalf("ordinary directory: %v", err)
	}
	if _, err := client.Stat("/data"); !os.IsNotExist(err) {
		t.Fatalf("expected removed directory, got %v", err)
	}
}
