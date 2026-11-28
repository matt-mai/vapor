package catalogue

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/gzip"

	"github.com/matt-mai/vapor/internal/cache"
)

// The header bound exists to stop a hostile archive from being walked forever.
// Walking the real limit costs a hundred thousand headers, so this test passes a
// small one: the check must still fire exactly at the limit, not one header early.
func TestSnapshotArchiveHeaderLimitInjectable(t *testing.T) {
	t.Parallel()
	const maxHeaders = 64
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	build := func(n int) []byte {
		var tarBuf bytes.Buffer
		writer := tar.NewWriter(&tarBuf)
		for range n {
			if writeErr := writer.WriteHeader(&tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}); writeErr != nil {
				t.Fatal(writeErr)
			}
		}
		if closeErr := writer.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		var gz bytes.Buffer
		gzipWriter := gzip.NewWriter(&gz)
		if _, writeErr := gzipWriter.Write(tarBuf.Bytes()); writeErr != nil {
			t.Fatal(writeErr)
		}
		if closeErr := gzipWriter.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		return gz.Bytes()
	}
	if _, limitErr := snapshotArchiveWithHeaderLimit(context.Background(), build(maxHeaders), store, maxHeaders); limitErr != nil {
		t.Fatalf("archive at the limit rejected: %v", limitErr)
	}
	_, limitErr := snapshotArchiveWithHeaderLimit(context.Background(), build(maxHeaders+1), store, maxHeaders)
	if limitErr == nil || !strings.Contains(limitErr.Error(), "headers") {
		t.Fatalf("error = %v, want the header bound", limitErr)
	}
}

// tar.Reader.Next consumes PAX and GNU long-name metadata headers internally
// and merges them into the following entry, so a bound that only counts
// returned entries would accept an archive whose metadata headers alone
// exceed it. The header bound must count every processed header block: with a
// long name per entry each entry costs two headers, so a limit equal to the
// entry count has to reject the archive.
func TestSnapshotArchiveHeaderLimitCountsMetadataHeaders(t *testing.T) {
	t.Parallel()
	const entries = 8
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	build := func(format tar.Format) []byte {
		var buffer bytes.Buffer
		writer := tar.NewWriter(&buffer)
		for i := range entries {
			name := fmt.Sprintf("%s-%03d", strings.Repeat("d", 140), i)
			header := &tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755, Format: format}
			if writeErr := writer.WriteHeader(header); writeErr != nil {
				t.Fatal(writeErr)
			}
		}
		if closeErr := writer.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		return buffer.Bytes()
	}
	for _, format := range []tar.Format{tar.FormatPAX, tar.FormatGNU} {
		// Two header blocks per entry: the metadata header plus the entry.
		if _, err := snapshotArchiveWithHeaderLimit(context.Background(), build(format), store, 2*entries); err != nil {
			t.Fatalf("format %v: archive at the header limit rejected: %v", format, err)
		}
		// One header short of the entry count in returned entries alone.
		_, limitErr := snapshotArchiveWithHeaderLimit(context.Background(), build(format), store, entries)
		if limitErr == nil || !strings.Contains(limitErr.Error(), "headers") {
			t.Fatalf("format %v: error = %v, want the header bound", format, limitErr)
		}
	}
}

type countingStore struct {
	stored int
}

func (s *countingStore) StoreContext(_ context.Context, _ io.Reader, _ string, _ int64) error {
	s.stored++
	return nil
}

// The entry limit must stop the directory walk while it is still enumerating:
// a whole directory read would cache every file before the limit fires. With
// a chunk size of two and a limit of four, exactly the first four files may
// be read and cached out of ten.
func TestDirectoryWalkStopsAtEntryLimit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := range 10 {
		name := filepath.Join(dir, fmt.Sprintf("file-%02d", i))
		if err := os.WriteFile(name, []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	store := &countingStore{}
	walk := &directoryWalk{
		root:       root,
		store:      store,
		maxEntries: 4,
		chunkSize:  2,
		entries:    make([]Entry, 0, 2),
		budget:     MaxTreeContentSize,
	}
	walkErr := walk.run(".")
	if walkErr == nil || !strings.Contains(walkErr.Error(), "more than 4 entries") {
		t.Fatalf("error = %v, want the entry bound", walkErr)
	}
	if store.stored != 4 {
		t.Fatalf("cached %d files, want the walk to stop at the limit and cache 4", store.stored)
	}

	atLimit := &directoryWalk{
		root:       root,
		store:      &countingStore{},
		maxEntries: 10,
		chunkSize:  2,
		entries:    make([]Entry, 0, 2),
		budget:     MaxTreeContentSize,
	}
	if err := atLimit.run("."); err != nil {
		t.Fatalf("directory at the entry limit rejected: %v", err)
	}
}
