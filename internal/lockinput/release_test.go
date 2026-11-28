package lockinput

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/cache"
	"github.com/matt-mai/vapor/internal/distro/deb"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

// TestAcquireIndexesDoesNotParseBytesFromACanceledRun is the caller side of the
// cancellation rule: the fetcher answers with valid index bytes after the run was
// canceled, acquisition ends with them in hand, and the index must not be parsed.
func TestAcquireIndexesDoesNotParseBytesFromACanceledRun(t *testing.T) {
	t.Parallel()
	content := []byte("Package: demo\nVersion: 1.0-1\nArchitecture: amd64\n" +
		"Filename: pool/main/d/demo/demo_1.0-1_amd64.deb\nSize: 1\nSHA256: " + strings.Repeat("ab", 32) + "\n\n")
	var buf bytes.Buffer
	writer := gzip.NewWriter(&buf)
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := buf.Bytes()
	compressedSum := sha256.Sum256(compressed)
	plainSum := sha256.Sum256(content)
	release := &deb.Release{Files: map[string]deb.ReleaseFile{
		"main/binary-amd64/Packages.gz": {SHA256: hex.EncodeToString(compressedSum[:]), Size: int64(len(compressed))},
		"main/binary-amd64/Packages":    {SHA256: hex.EncodeToString(plainSum[:]), Size: int64(len(content))},
	}}
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	request := &Request{Cache: store}
	state := &repository{
		record:     lock.Repository{Name: "ubuntu", Platform: "linux/amd64", Suite: "resolute", Architecture: "amd64"},
		components: []string{"main"},
		byHash:     deb.ByHashDisable,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetcher := releaseFetchFunc(func(context.Context, string) (io.ReadCloser, error) {
		cancel()
		return io.NopCloser(bytes.NewReader(compressed)), nil
	})
	err = acquireIndexes(ctx, request, state, release, fetcher, newAcquisitionBudget())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if len(state.packages) != 0 {
		t.Fatalf("packages = %d, want none parsed from a canceled run", len(state.packages))
	}
}

type releaseFetchFunc func(context.Context, string) (io.ReadCloser, error)

func (f releaseFetchFunc) Fetch(ctx context.Context, name string) (io.ReadCloser, error) {
	return f(ctx, name)
}
