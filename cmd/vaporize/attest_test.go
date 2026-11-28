package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestOpenImageDirRefusesANonDirectory checks that a symlink or a plain file at the
// image's own directory is refused instead of followed.
func TestOpenImageDirRefusesANonDirectory(t *testing.T) {
	t.Parallel()
	rootPath := t.TempDir()
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	target := t.TempDir()
	if err := os.Symlink(target, filepath.Join(rootPath, "linked")); err != nil {
		t.Fatal(err)
	}
	if _, err := openImageDir(root, rootPath, "linked"); err == nil {
		t.Fatal("a symlink at the image's directory was accepted")
	}
	if err := os.WriteFile(filepath.Join(rootPath, "file"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := openImageDir(root, rootPath, "file"); err == nil {
		t.Fatal("a plain file at the image's directory was accepted")
	}
}

// TestOpenImageDirUsesTheOpenedHandle checks that writes and removals go through the
// directory opened once: replacing the image's name with a symlink after the open
// redirects nothing, and the operations land in the directory the handle holds.
func TestOpenImageDirUsesTheOpenedHandle(t *testing.T) {
	t.Parallel()
	rootPath := t.TempDir()
	root, err := os.OpenRoot(rootPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	imageDir, err := openImageDir(root, rootPath, "image")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = imageDir.Close() }()

	// Move the validated directory aside and plant a symlink at its old name, as a
	// concurrent change inside the shared root would.
	moved := filepath.Join(rootPath, "image-moved")
	err = os.Rename(filepath.Join(rootPath, "image"), moved)
	if err != nil {
		t.Fatal(err)
	}
	foreign := t.TempDir()
	err = os.Symlink(foreign, filepath.Join(rootPath, "image"))
	if err != nil {
		t.Fatal(err)
	}

	name := "linux-amd64-provenance.json"
	err = writeAtomic(imageDir, ".", name, []byte(`{"new":true}`))
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(moved, name))
	if err != nil || string(body) != `{"new":true}` {
		t.Fatalf("write through the opened handle: body=%q err=%v", body, err)
	}
	err = os.WriteFile(filepath.Join(moved, "linux-amd64-vex.json"), []byte("{}"), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	err = retireAttestations(imageDir, map[string]bool{name: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(filepath.Join(moved, "linux-amd64-vex.json")); !os.IsNotExist(statErr) {
		t.Fatalf("retirement through the opened handle missed the stale statement: %v", statErr)
	}
	entries, err := os.ReadDir(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("the symlink target was touched: %v", entries)
	}
}
