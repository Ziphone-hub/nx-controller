package main

import (
	"syscall"

	"golang.org/x/sys/unix"
	"nx-controller/internal/wgconfig"
)

func bindJobInterface(_, _ string, raw syscall.RawConn) error {
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		bindErr = unix.BindToDevice(int(fd), wgconfig.Interface)
	}); err != nil {
		return err
	}
	return bindErr
}
