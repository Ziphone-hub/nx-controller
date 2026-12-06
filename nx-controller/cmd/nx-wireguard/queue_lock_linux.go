package main

import (
	"os"
	"syscall"
)

func checkQueueLock(lock *os.File) error {
	return syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
