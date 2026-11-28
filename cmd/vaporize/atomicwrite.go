package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// atomicFS is the part of a file system an atomic replace needs: a fresh temporary
// file beside the destination, a rename onto the destination, and a removal of the
// temporary file when the rename never happened. *os.Root satisfies it with names
// relative to the root; osFS adapts the package-level operations with real paths.
type atomicFS interface {
	OpenFile(name string, flag int, perm os.FileMode) (*os.File, error)
	Rename(oldpath, newpath string) error
	Remove(name string) error
}

// osFS adapts the package-level file operations to atomicFS.
type osFS struct{}

func (osFS) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(name, flag, perm)
}
func (osFS) Rename(oldpath, newpath string) error { return os.Rename(oldpath, newpath) }
func (osFS) Remove(name string) error             { return os.Remove(name) }

// writeFileAtomic replaces path with data by writing a temporary file beside it and
// renaming it into place, so a reader sees either the previous bytes or the complete
// new ones. The write never follows a symlink planted at the destination: the link is
// what gets replaced.
func writeFileAtomic(path string, data []byte) error {
	return writeAtomic(osFS{}, filepath.Dir(path), filepath.Base(path), data)
}

// writeAtomic replaces the file name inside dir with data by writing a temporary file
// beside it and renaming it into place. dir and name are relative to store when store
// is an *os.Root, so the whole replace stays confined to that root. The rename never
// follows a symlink planted at the destination: the link is what gets replaced.
func writeAtomic(store atomicFS, dir, name string, data []byte) (err error) {
	temp, err := newTempName(name)
	if err != nil {
		return err
	}
	tempPath := filepath.Join(dir, temp)
	file, err := store.OpenFile(tempPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary file for %s: %w", name, err)
	}
	published := false
	defer func() {
		if !published {
			_ = store.Remove(tempPath)
		}
	}()
	written, writeErr := file.Write(data)
	if writeErr == nil && written != len(data) {
		writeErr = io.ErrShortWrite
	}
	var syncErr error
	if writeErr == nil {
		syncErr = file.Sync()
	}
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("write temporary file for %s: %w", name, err)
	}
	if err := store.Rename(tempPath, filepath.Join(dir, name)); err != nil {
		return fmt.Errorf("publish %s: %w", name, err)
	}
	published = true
	return nil
}

// newTempName builds a temporary name for name with a random suffix, so two writers
// never share a temporary file.
func newTempName(name string) (string, error) {
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate temporary name for %s: %w", name, err)
	}
	return ".vapor-" + name + "-" + hex.EncodeToString(suffix[:]), nil
}
