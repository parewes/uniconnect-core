package main

import (
	"errors"
	"os"
)

var again []os.Signal

func isAgain(os.Signal) bool { return false }

func beginAnew() error { return errors.New("not in Windows") }
