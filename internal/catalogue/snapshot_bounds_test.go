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

// The entry limit must be charged before an entry's work: with a chunk size
// of three and a limit of four, the limit is crossed mid-chunk, and the fifth
// file must be rejected without being read or cached — not cached first and
// rejected afterwards.
func TestDirectoryWalkChargesEntryBeforeWork(t *testing.T) {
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
		chunkSize:  3,
		entries:    make([]Entry, 0, 3),
		budget:     MaxTreeContentSize,
	}
	walkErr := walk.run(".")
	if walkErr == nil || !strings.Contains(walkErr.Error(), "more than 4 entries") {
		t.Fatalf("error = %v, want the entry bound", walkErr)
	}
	if store.stored != 4 {
		t.Fatalf("cached %d files, want the over-limit file charged before its work and 4 cached", store.stored)
	}
}

// tarHeaderBlock builds one raw 512-byte tar header block with a valid
// checksum, for archives the archive/tar writer cannot produce itself.
func tarHeaderBlock(name string, typeflag byte, size int64) [tarBlockSize]byte {
	var block [tarBlockSize]byte
	copy(block[0:100], name)
	copy(block[100:108], "0000644\x00")
	copy(block[108:116], "0000000\x00")
	copy(block[116:124], "0000000\x00")
	copy(block[124:136], fmt.Sprintf("%011o\x00", size))
	copy(block[136:148], "00000000000\x00")
	block[156] = typeflag
	copy(block[257:263], "ustar\x00")
	copy(block[263:265], "00")
	for i := 148; i < 156; i++ {
		block[i] = ' '
	}
	var sum int64
	for _, b := range block[:] {
		sum += int64(b)
	}
	copy(block[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return block
}

// paxRecords builds PAX extended-header data holding the given records in
// "<length> <key>=<value>\n" form. The header's size field must count only
// these bytes; block padding on disk is added separately.
func paxRecords(records ...string) []byte {
	var data []byte
	for _, record := range records {
		body := record + "\n"
		length := len(body) + 1
		for {
			full := fmt.Sprintf("%d %s", length, body)
			if len(full) == length {
				data = append(data, full...)
				break
			}
			length = len(full)
		}
	}
	return data
}

// appendPadded writes data followed by zero padding up to a block boundary.
func appendPadded(buffer *bytes.Buffer, data []byte) {
	buffer.Write(data)
	for buffer.Len()%tarBlockSize != 0 {
		buffer.WriteByte(0)
	}
}

// The tar.Reader merges a PAX extended header's records into the next entry,
// so a "size" record replaces that entry's own size field when its data length
// is decided. The header bound must walk the blocks with the parser's size:
// with the override larger than the header's size field, the entry's data
// blocks must pass as data, not be counted as headers.
func TestSnapshotArchiveHeaderLimitHonorsPAXSizeOverride(t *testing.T) {
	t.Parallel()
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// The PAX size record says 600 while the entry's own size field says 0;
	// the entry's 600 bytes of data occupy two blocks.
	var larger bytes.Buffer
	pax := paxRecords("size=600")
	block := tarHeaderBlock("pax", tar.TypeXHeader, int64(len(pax)))
	larger.Write(block[:])
	appendPadded(&larger, pax)
	block = tarHeaderBlock("a", tar.TypeReg, 0)
	larger.Write(block[:])
	appendPadded(&larger, bytes.Repeat([]byte("x"), 600))
	block = tarHeaderBlock("b", tar.TypeReg, 1)
	larger.Write(block[:])
	appendPadded(&larger, []byte("y"))
	larger.Write(make([]byte, 2*tarBlockSize))
	// The override keeps the real header count at three: pax, a, b.
	tree, err := snapshotArchiveWithHeaderLimit(context.Background(), larger.Bytes(), store, 3)
	if err != nil {
		t.Fatalf("archive at the header limit rejected: %v", err)
	}
	entries := tree.Entries()
	if len(entries) != 2 || entries[0].Path != "a" || entries[0].Size != 600 ||
		entries[1].Path != "b" || entries[1].Size != 1 {
		t.Fatalf("entries = %#v, want a (600 bytes) and b (1 byte)", entries)
	}

	// The override says 10 while the entry's own size field says 2048 (four
	// blocks), but only one data block follows on disk. The directory headers
	// after it must still be counted: at a limit of four this archive has
	// seven headers and must be rejected.
	var smaller bytes.Buffer
	pax = paxRecords("size=10")
	block = tarHeaderBlock("pax", tar.TypeXHeader, int64(len(pax)))
	smaller.Write(block[:])
	appendPadded(&smaller, pax)
	block = tarHeaderBlock("a", tar.TypeReg, 2048)
	smaller.Write(block[:])
	appendPadded(&smaller, bytes.Repeat([]byte("x"), 10))
	for i := range 5 {
		block = tarHeaderBlock(fmt.Sprintf("d%d", i), tar.TypeDir, 0)
		smaller.Write(block[:])
	}
	smaller.Write(make([]byte, 2*tarBlockSize))
	_, limitErr := snapshotArchiveWithHeaderLimit(context.Background(), smaller.Bytes(), store, 4)
	if limitErr == nil || !strings.Contains(limitErr.Error(), "headers") {
		t.Fatalf("error = %v, want the header bound", limitErr)
	}
}
