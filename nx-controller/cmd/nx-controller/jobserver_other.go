//go:build !linux

package main

import (
	"errors"
	"syscall"
)

func bindJobInterface(_, _ string, _ syscall.RawConn) error {
	return errors.New("the private job listener requires Linux WireGuard interface binding")
}
