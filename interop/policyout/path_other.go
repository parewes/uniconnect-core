//go:build !windows

package policyout

func longPath(p string) string { return p }
