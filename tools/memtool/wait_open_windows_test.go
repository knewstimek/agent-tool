package memtool

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"
)

var waitOpenTestMarker = [...]byte{'m', 'e', 'm', 't', 'o', 'o', 'l', '-', 'w', 'a', 'i', 't', '-', 'm', 'a', 'r'}

func TestWaitOpenHelper(t *testing.T) {
	if os.Getenv("MEMTOOL_WAIT_OPEN_TEST_CHILD") != "1" {
		return
	}
	fmt.Printf("0x%X\n", uintptr(unsafe.Pointer(&waitOpenTestMarker[0])))
	_, _ = bufio.NewReader(os.Stdin).ReadByte()
}

func TestWaitOpenRetainsDistinctProcessHandles(t *testing.T) {
	path, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := processIDsByName(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addresses := make(map[int]string)
	for range 2 {
		cmd := exec.CommandContext(ctx, path, "-test.run=^TestWaitOpenHelper$")
		cmd.Env = append(os.Environ(), "MEMTOOL_WAIT_OPEN_TEST_CHILD=1")
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = stdin.Close()
			_ = cmd.Wait()
		})
		line, err := bufio.NewReader(stdout).ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		addresses[cmd.Process.Pid] = strings.TrimSpace(line)
	}
	shortCtx, stop := context.WithTimeout(ctx, 40*time.Millisecond)
	early, earlyErr := watchNewProcesses(ctx, shortCtx, path, baseline, time.Second, 2)
	stop()
	for _, session := range early {
		t.Cleanup(func() { _ = pool.remove(session.id) })
	}
	if earlyErr == nil || len(early) != 0 {
		t.Fatalf("opened %d sessions before the first poll: %v", len(early), earlyErr)
	}
	sessions, err := watchNewProcesses(context.Background(), ctx, path, baseline, 5*time.Millisecond, 2)
	for _, session := range sessions {
		t.Cleanup(func() { _ = pool.remove(session.id) })
	}
	if err != nil || len(sessions) != 2 {
		t.Fatalf("opened %d sessions: %v", len(sessions), err)
	}
	for _, session := range sessions {
		address, ok := addresses[session.pid]
		if !ok {
			t.Fatalf("opened unexpected PID %d", session.pid)
		}
		delete(addresses, session.pid)
		result, output, err := Handle(ctx, nil, MemtoolInput{
			Operation: "read", SessionID: session.id, Address: address, Length: 16,
		})
		if err != nil || result.IsError || !strings.Contains(output.Result, "memtool-wait-mar") {
			t.Fatalf("read from retained handle: %s (%v)", output.Result, err)
		}
		duplicate, skip, err := openWatchedProcess(ctx, uint32(session.pid), path)
		if err != nil || !skip || duplicate != nil {
			t.Fatalf("duplicate PID %d was not skipped: %v", session.pid, err)
		}
	}
}
