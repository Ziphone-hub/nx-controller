package jobclient

import (
	"syscall"

	"nx-controller/internal/wgconfig"
)

func bindService(_, _ string, raw syscall.RawConn) error {
	var bindErr error
	if err := raw.Control(func(fd uintptr) {
		bindErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, wgconfig.Interface)
	}); err != nil {
		return err
	}
	return bindErr
}
