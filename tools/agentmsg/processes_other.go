//go:build !windows && !linux && !darwin

package agentmsg

import "errors"

func runningProcesses(string) ([]process, error) { return nil, errors.ErrUnsupported }
