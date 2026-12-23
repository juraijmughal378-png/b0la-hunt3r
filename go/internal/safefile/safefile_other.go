//go:build !unix

package safefile

import "os"

func openRead(path string) (*os.File, error) {
	return os.Open(path)
}

func openWrite(path string, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
}
