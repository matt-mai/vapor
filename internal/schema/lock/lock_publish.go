package lock

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type lockPublishOps struct {
	createTemp func(root *os.Root, pattern string) (string, *os.File, error)
	write      func(*os.File, []byte) (int, error)
	sync       func(*os.File) error
	close      func(*os.File) error
	rename     func(root *os.Root, oldName, newName string) error
	remove     func(root *os.Root, name string) error
}

var defaultLockPublishOps = lockPublishOps{
	createTemp: createLockTemp,
	write:      (*os.File).Write,
	sync:       (*os.File).Sync,
	close:      (*os.File).Close,
	rename:     (*os.Root).Rename,
	remove:     (*os.Root).Remove,
}

// PinLockDir opens dir as a pinned root. Every create, rename and remove through
// the handle lands in the directory that was open when the pin was taken, even if
// the path is replaced or re-pointed underneath it afterwards.
func PinLockDir(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("pin lock output directory: %w", err)
	}
	return root, nil
}

// PinnedTo reports whether dir still names the directory root was opened on. A
// directory swapped between path resolution and pinning is reported as false, so
// callers can refuse instead of validating one location and publishing into another.
func PinnedTo(root *os.Root, dir string) (bool, error) {
	pinned, err := root.Stat(".")
	if err != nil {
		return false, fmt.Errorf("stat pinned lock output directory: %w", err)
	}
	current, err := os.Stat(dir)
	if err != nil {
		return false, err
	}
	return os.SameFile(pinned, current), nil
}

// PinnedToFile reports whether root was opened on the same directory that info
// describes. A directory replaced after info was captured but before the pin is
// reported as false even when the path still resolves to the replacement, so a
// caller that validated one directory cannot publish into its replacement.
func PinnedToFile(root *os.Root, info os.FileInfo) (bool, error) {
	pinned, err := root.Stat(".")
	if err != nil {
		return false, fmt.Errorf("stat pinned lock output directory: %w", err)
	}
	return os.SameFile(pinned, info), nil
}

// PublishLockfile writes the canonical YAML encoding to path. It does not verify
// the lock against a spec; callers must do that first.
//
// The destination is never opened or truncated. A 0600 temporary file in the same
// directory is written, synced and closed, then renamed into place. Any failure
// before the rename leaves the previous file untouched and removes the temporary
// file. The parent directory is pinned for the whole write, so a directory swapped
// while the lock is being assembled cannot redirect the publication.
func PublishLockfile(path string, lock *Lockfile) error {
	root, err := PinLockDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return PublishLockfileIn(root, filepath.Base(path), lock)
}

// PublishLockfileIn writes the canonical YAML encoding to name inside root, a
// directory pinned with PinLockDir. Validating the destination and publishing it
// through the same pinned root keeps both on one directory.
func PublishLockfileIn(root *os.Root, name string, lock *Lockfile) error {
	data, err := lock.CanonicalYAML()
	if err != nil {
		return fmt.Errorf("encode lock for publication: %w", err)
	}
	return publishLockfileIn(root, name, data, defaultLockPublishOps)
}

func publishLockfileIn(root *os.Root, name string, data []byte, ops lockPublishOps) (err error) {
	tempName, file, err := ops.createTemp(root, ".vapor-lock-*")
	if err != nil {
		return fmt.Errorf("create lock temporary file: %w", err)
	}
	published := false
	defer func() {
		if published {
			return
		}
		if removeErr := ops.remove(root, tempName); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove lock temporary file: %w", removeErr))
		}
	}()

	written, writeErr := ops.write(file, data)
	if writeErr == nil && written != len(data) {
		writeErr = io.ErrShortWrite
	}
	if writeErr != nil {
		return errors.Join(fmt.Errorf("write lock temporary file: %w", writeErr), closeLockTemp(ops, file))
	}
	if syncErr := ops.sync(file); syncErr != nil {
		return errors.Join(fmt.Errorf("sync lock temporary file: %w", syncErr), closeLockTemp(ops, file))
	}
	if closeErr := ops.close(file); closeErr != nil {
		return fmt.Errorf("close lock temporary file: %w", closeErr)
	}
	if renameErr := ops.rename(root, tempName, name); renameErr != nil {
		return fmt.Errorf("publish lock file: %w", renameErr)
	}
	published = true
	return nil
}

// createLockTemp creates a fresh 0600 temporary file inside the pinned root. The
// name is relative to the root, so the file is created in the pinned directory
// even when the path that named it has since been swapped.
func createLockTemp(root *os.Root, pattern string) (string, *os.File, error) {
	prefix, suffix := splitTempPattern(pattern)
	for range 10000 {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", nil, fmt.Errorf("generate lock temporary name: %w", err)
		}
		name := prefix + hex.EncodeToString(random[:]) + suffix
		file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		// os.Root reports the joined path on the file; the rename and cleanup
		// need the name relative to the root.
		return name, file, nil
	}
	return "", nil, errors.New("lock temporary file name space exhausted")
}

func splitTempPattern(pattern string) (prefix, suffix string) {
	if index := strings.LastIndex(pattern, "*"); index >= 0 {
		return pattern[:index], pattern[index+1:]
	}
	return pattern, ""
}

func closeLockTemp(ops lockPublishOps, file *os.File) error {
	if err := ops.close(file); err != nil {
		return fmt.Errorf("close lock temporary file: %w", err)
	}
	return nil
}
