//go:build linux

package oci

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// A context canceled at the last moment still cancels: the check sits immediately
// before the rename, so a staged export that is complete and ready is never
// published.
func TestPublishExport_ChecksCancellationImmediatelyBeforeRename(t *testing.T) {
	parent := t.TempDir()
	staged := filepath.Join(parent, "staged")
	if err := os.WriteFile(staged, []byte("complete\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(parent, "published")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := publishExport(ctx, staged, dst, tarballExport); err == nil {
		t.Fatal("published a staged export with a canceled context")
	}
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Fatalf("canceled publish reached the destination: %v", err)
	}
}

// A live context publishes the same staged export, so the check above guards the
// rename rather than replacing it.
func TestPublishExport_PublishesWithALiveContext(t *testing.T) {
	parent := t.TempDir()
	staged := filepath.Join(parent, "staged")
	if err := os.WriteFile(staged, []byte("complete\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(parent, "published")
	if err := publishExport(t.Context(), staged, dst, tarballExport); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if _, err := os.Lstat(dst); err != nil {
		t.Fatalf("live publish left no destination: %v", err)
	}
}
