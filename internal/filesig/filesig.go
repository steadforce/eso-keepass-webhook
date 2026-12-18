// Package filesig detects changes of files, also when Kubernetes replaces them atomically.
package filesig

import (
	"os"
	"syscall"
)

// Signature identifies a version of a file: its inode, modification time and size.
// OK is false for a file that cannot be read.
type Signature struct {
	OK    bool
	Inode uint64
	Mtime int64
	Size  int64
}

// Of returns the signature of path. stat follows symlinks, so an atomic Secret update, which
// switches a symlink to a new directory, changes the inode.
func Of(path string) Signature {
	info, err := os.Stat(path)
	if err != nil {
		return Signature{}
	}
	sig := Signature{OK: true, Mtime: info.ModTime().UnixNano(), Size: info.Size()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		sig.Inode = st.Ino
	}
	return sig
}

// ReadSecret reads a secret from a file, ignoring trailing line breaks.
func ReadSecret(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the path comes from the operator's configuration
	if err != nil {
		return "", err
	}
	return trimLineBreaks(string(data)), nil
}

func trimLineBreaks(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}
