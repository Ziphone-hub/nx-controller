//go:build !linux

package jobclient

import "syscall"

func bindService(_, _ string, _ syscall.RawConn) error { return ErrUnavailable }
