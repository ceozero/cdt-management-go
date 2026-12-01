//go:build !linux

package entrypoint

import "io"

// PrepareAndDropPrivileges on non-Linux systems simply ensures dataDir is writable.
func PrepareAndDropPrivileges(dataDir string, _ func(string) string, _ io.Writer) error {
	return VerifyWritable(dataDir)
}
