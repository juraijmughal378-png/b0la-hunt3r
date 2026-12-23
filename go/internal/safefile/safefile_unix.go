//go:build unix

package safefile

import (
	"os"
	"syscall"
)

func openRead(path string) (*os.File, error) {
	fd, err := syscall.Open(path,
		os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

func openWrite(path string, perm os.FileMode) (*os.File, error) {
	fd, err := syscall.Open(path,
		os.O_WRONLY|os.O_CREATE|os.O_TRUNC|
			syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC,
		uint32(perm.Perm()))
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}
