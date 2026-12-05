package memtool

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func waitOpen(parent context.Context, path string, timeout, interval time.Duration, count int) ([]*scanSession, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("process_path must be an absolute executable path")
	}
	path = filepath.Clean(path)
	name := filepath.Base(path)
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	baseline, err := processIDsByName(name)
	if err != nil {
		return nil, err
	}
	return watchNewProcesses(parent, ctx, path, baseline, interval, count)
}

func watchNewProcesses(parent, ctx context.Context, path string, baseline map[uint32]bool, interval time.Duration, count int) ([]*scanSession, error) {
	name := filepath.Base(path)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var sessions []*scanSession
	handled := make(map[uint32]bool)
	var lastOpenError error
	for len(sessions) < count {
		select {
		case <-ctx.Done():
			if parent.Err() != nil {
				for _, session := range sessions {
					_ = pool.remove(session.id)
				}
				return nil, parent.Err()
			}
			if lastOpenError != nil {
				return sessions, fmt.Errorf("timed out opening a matching process: %w", lastOpenError)
			}
			return sessions, fmt.Errorf("timed out waiting for a new matching process")
		case <-ticker.C:
		}
		if ctx.Err() != nil {
			continue
		}

		pids, err := processIDsByName(name)
		if err != nil {
			return sessions, err
		}
		for pid := range baseline {
			if !pids[pid] {
				delete(baseline, pid)
			}
		}
		for pid := range handled {
			if !pids[pid] {
				delete(handled, pid)
			}
		}
		for pid := range pids {
			if ctx.Err() != nil || len(sessions) == count {
				break
			}
			if baseline[pid] || handled[pid] {
				continue
			}
			session, skip, err := openWatchedProcess(ctx, pid, path)
			if err != nil {
				if errors.Is(err, errWaitOpenCapacity) {
					return sessions, err
				}
				if ctx.Err() == nil {
					lastOpenError = err
				}
			}
			if session != nil {
				sessions = append(sessions, session)
			}
			if skip || session != nil {
				handled[pid] = true
			}
		}
	}
	return sessions, nil
}

var errWaitOpenCapacity = errors.New("wait_open session limit reached, close a session to open more processes")

func openWatchedProcess(ctx context.Context, pid uint32, path string) (*scanSession, bool, error) {
	pool.mu.Lock()
	defer pool.mu.Unlock()

	openSessions := 0
	for _, session := range pool.sessions {
		if session.pid == int(pid) {
			return nil, true, nil
		}
		if session.waitOpen {
			openSessions++
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	query, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("PID %d: could not verify executable path: %w", pid, err)
	}
	defer windows.CloseHandle(query)
	match, err := matchesProcessPath(query, path)
	if err != nil || !match {
		return nil, err == nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	h, err := windows.OpenProcess(processVMRead|processQueryInfo|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil, false, fmt.Errorf("PID %d: OpenProcess: %w", pid, err)
	}
	reader := &windowsReader{handle: h, pid: int(pid)}
	keep := false
	defer func() {
		if !keep {
			reader.Close()
		}
	}()

	state, err := windows.WaitForSingleObject(h, 0)
	if err != nil {
		return nil, false, err
	}
	if state != uint32(windows.WAIT_TIMEOUT) {
		return nil, true, fmt.Errorf("PID %d exited before its handle could be retained", pid)
	}
	if openSessions >= maxWaitOpenSessions {
		return nil, false, errWaitOpenCapacity
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	now := time.Now()
	session := &scanSession{id: newSessionID(), pid: int(pid), waitOpen: true, reader: reader, createdAt: now, lastUsed: now}
	pool.sessions[session.id] = session
	keep = true
	return session, false, nil
}

func matchesProcessPath(handle windows.Handle, path string) (bool, error) {
	var buffer [32768]uint16
	size := uint32(len(buffer))
	if err := windows.QueryFullProcessImageName(handle, 0, &buffer[0], &size); err != nil {
		return false, fmt.Errorf("query process image path: %w", err)
	}
	image := filepath.Clean(windows.UTF16ToString(buffer[:size]))
	return strings.EqualFold(image, path), nil
}

func processIDsByName(name string) (map[uint32]bool, error) {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("enumerate processes: %w", err)
	}
	defer windows.CloseHandle(snapshot)

	pids := make(map[uint32]bool)
	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = windows.Process32First(snapshot, &entry); err == nil; err = windows.Process32Next(snapshot, &entry) {
		if strings.EqualFold(windows.UTF16ToString(entry.ExeFile[:]), name) {
			pids[entry.ProcessID] = true
		}
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil, fmt.Errorf("enumerate processes: %w", err)
	}
	return pids, nil
}
