package memtool

import (
	"context"
	"fmt"
	"strings"
	"time"

	"agent-tool/common"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxWaitOpenSessions = 32

func opWaitOpen(ctx context.Context, input MemtoolInput) (*mcp.CallToolResult, MemtoolOutput, error) {
	timeout, ok := common.FlexInt(input.TimeoutSec)
	if input.TimeoutSec == nil {
		timeout = 30
	}
	if !ok || timeout < 1 || timeout > 300 {
		return errorResult("timeout_sec must be an integer from 1 to 300")
	}
	interval, ok := common.FlexInt(input.PollIntervalMS)
	if input.PollIntervalMS == nil {
		interval = 20
	}
	if number, numeric := input.PollIntervalMS.(float64); numeric && number != float64(interval) {
		ok = false
	}
	if !ok || interval < 1 || interval > 1000 {
		return errorResult("poll_interval_ms must be an integer from 1 to 1000")
	}
	count, ok := common.FlexInt(input.MaxMatches)
	if input.MaxMatches == nil {
		count = 1
	}
	if !ok || count < 1 || count > maxWaitOpenSessions {
		return errorResult("max_matches must be an integer from 1 to %d", maxWaitOpenSessions)
	}

	sessions, err := waitOpen(ctx, strings.TrimSpace(input.ProcessPath), time.Duration(timeout)*time.Second, time.Duration(interval)*time.Millisecond, count)
	if len(sessions) == 0 {
		return errorResult("%v", err)
	}
	var result strings.Builder
	for _, session := range sessions {
		fmt.Fprintf(&result, "PID: %d, session_id: %s\n", session.pid, session.id)
	}
	if err != nil {
		fmt.Fprintf(&result, "Opened %d of %d: %v\n", len(sessions), count, err)
	}
	return successResult(strings.TrimSpace(result.String()))
}

func openReadTarget(input MemtoolInput) (ProcessReader, func(), error) {
	if input.SessionID != "" {
		session, ok := pool.get(input.SessionID)
		if !ok {
			return nil, nil, fmt.Errorf("session %q not found", input.SessionID)
		}
		if !session.waitOpen || (input.PIDInt > 0 && input.PIDInt != session.pid) {
			session.release()
			return nil, nil, fmt.Errorf("session %q is not a wait_open session for the requested PID", input.SessionID)
		}
		return session.reader, session.release, nil
	}
	if input.PIDInt <= 0 {
		return nil, nil, fmt.Errorf("pid or session_id is required")
	}
	reader := newProcessReader()
	if err := reader.Open(input.PIDInt, false, input.ForceDACLBool); err != nil {
		return nil, nil, err
	}
	return reader, reader.Close, nil
}
