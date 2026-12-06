//go:build !linux

package main

import (
	"errors"
	"os"
)

func checkQueueLock(_ *os.File) error {
	return errors.New("the WireGuard queue requires a Linux service lock")
}
