//go:build !windows && !linux && !darwin && !freebsd

package analyze

func resultGeneration(string) string { return "" }
