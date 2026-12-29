//go:build !windows

package main

import (
	"os"
	"syscall"
)

var again = []os.Signal{syscall.SIGHUP}

func isAgain(s os.Signal) bool { return s == syscall.SIGHUP }

func beginAnew() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	return syscall.Exec(self, os.Args, os.Environ())
}
