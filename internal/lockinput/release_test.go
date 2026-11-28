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

// TestAcquireIndexesStopsWhenALaterIndexIsCanceled covers the loop side of the
// cancellation rule: the first component is acquired and scanned, the run ends
// while the second component's index is in flight, and acquisition stops there —
// the canceled index is neither parsed nor recorded.
func TestAcquireIndexesStopsWhenALaterIndexIsCanceled(t *testing.T) {
	t.Parallel()
	packageStanza := func(name string) []byte {
		return []byte("Package: " + name + "\nVersion: 1.0-1\nArchitecture: amd64\n" +
			"Filename: pool/main/d/" + name + "/" + name + "_1.0-1_amd64.deb\nSize: 1\nSHA256: " + strings.Repeat("ab", 32) + "\n\n")
	}
	gzipBytes := func(t *testing.T, content []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		writer := gzip.NewWriter(&buf)
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	mainContent := packageStanza("demo")
	extraContent := packageStanza("extra")
	mainCompressed := gzipBytes(t, mainContent)
	extraCompressed := gzipBytes(t, extraContent)
	mainSum := sha256.Sum256(mainCompressed)
	extraSum := sha256.Sum256(extraCompressed)
	mainPlainSum := sha256.Sum256(mainContent)
	extraPlainSum := sha256.Sum256(extraContent)
	release := &deb.Release{Files: map[string]deb.ReleaseFile{
		"main/binary-amd64/Packages.gz":  {SHA256: hex.EncodeToString(mainSum[:]), Size: int64(len(mainCompressed))},
		"main/binary-amd64/Packages":     {SHA256: hex.EncodeToString(mainPlainSum[:]), Size: int64(len(mainContent))},
		"extra/binary-amd64/Packages.gz": {SHA256: hex.EncodeToString(extraSum[:]), Size: int64(len(extraCompressed))},
		"extra/binary-amd64/Packages":    {SHA256: hex.EncodeToString(extraPlainSum[:]), Size: int64(len(extraContent))},
	}}
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	request := &Request{Cache: store}
	state := &repository{
		record:     lock.Repository{Name: "ubuntu", Platform: "linux/amd64", Suite: "resolute", Architecture: "amd64"},
		components: []string{"main", "extra"},
		byHash:     deb.ByHashDisable,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	fetcher := releaseFetchFunc(func(_ context.Context, name string) (io.ReadCloser, error) {
		switch name {
		case "dists/resolute/main/binary-amd64/Packages.gz":
			return io.NopCloser(bytes.NewReader(mainCompressed)), nil
		case "dists/resolute/extra/binary-amd64/Packages.gz":
			cancel()
			return io.NopCloser(bytes.NewReader(extraCompressed)), nil
		}
		return nil, errors.New("not found: " + name)
	})
	err = acquireIndexes(ctx, request, state, release, fetcher, newAcquisitionBudget())
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want the cancellation", err)
	}
	if len(state.packages) != 1 || state.packages[0].Name != "demo" {
		t.Fatalf("packages = %#v, want only the first component's package", state.packages)
	}
	if len(state.record.Indexes) != 1 || state.record.Indexes[0].Component != "main" {
		t.Fatalf("indexes = %#v, want only the first component's index recorded", state.record.Indexes)
	}
}

type releaseFetchFunc func(context.Context, string) (io.ReadCloser, error)

func (f releaseFetchFunc) Fetch(ctx context.Context, name string) (io.ReadCloser, error) {
	return f(ctx, name)
}

// Retained relation slots are charged against a per-platform budget that spans every
// index acquisition decodes, so a set of indexes cannot turn the per-field relation
// cap into an unbounded aggregate: the per-record charge is one unit, while one
// record may retain thousands of expressions per relation field. The charge runs
// while the index is decoded, before the field is split.
func TestAcquisitionBudgetBoundsAggregateRelationsPerPlatform(t *testing.T) {
	t.Parallel()
	stanza := func(name, depends string) []byte {
		return []byte("Package: " + name + "\nVersion: 1.0\nArchitecture: all\n" +
			"Filename: pool/main/" + name + "/" + name + "_1.0_all.deb\nSize: 1\nSHA256: " +
			strings.Repeat("ab", 32) + "\nDepends: " + depends + "\n\n")
	}
	state := &repository{
		record: lock.Repository{Name: "ubuntu", Platform: "linux/amd64", Suite: "resolute", Architecture: "amd64"},
	}
	budget := &acquisitionBudget{
		limit:    maxAcquiredPackages,
		retained: make(map[string]int),
		relations: map[string]*deb.RelationBudget{
			"linux/amd64": deb.NewRelationBudget(3, deb.MaxPackageRelationBytes),
		},
	}
	ctx := context.Background()
	index := &deb.Index{Component: "main", Architecture: "amd64"}
	// The first index retains two expressions.
	if err := scanAcquiredIndex(ctx, stanza("demo", "a, b"), index, state, budget); err != nil {
		t.Fatal(err)
	}
	// The second index crosses the aggregate of three while it is decoded, not
	// after both indexes were retained.
	err := scanAcquiredIndex(ctx, stanza("extra", "c, d"), index, state, budget)
	if err == nil || !strings.Contains(err.Error(), "exceed 3 expressions") {
		t.Fatalf("aggregate relation bound error = %v", err)
	}
	// Another platform keeps its own relation aggregate.
	other := &repository{
		record: lock.Repository{Name: "ubuntu", Platform: "linux/arm64", Suite: "resolute", Architecture: "arm64"},
	}
	otherIndex := &deb.Index{Component: "main", Architecture: "arm64"}
	if err := scanAcquiredIndex(ctx, stanza("demo", "a, b, c, d"), otherIndex, other, budget); err != nil {
		t.Fatalf("per-platform relation aggregate bled over: %v", err)
	}
}
