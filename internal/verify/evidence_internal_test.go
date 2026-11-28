package verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/distro/deb"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

type mapBlobs map[string][]byte

func (m mapBlobs) Open(digest string, _ int64) (io.ReadCloser, error) {
	data, ok := m[digest]
	if !ok {
		return nil, errors.New("blob not found")
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func stanza(name string, size int64) string {
	return fmt.Sprintf("Package: %s\nVersion: 1.0\nArchitecture: amd64\nFilename: pool/main/%s_1.0_amd64.deb\nSize: %d\nSHA256: %s\n\n",
		name, name, size, strings.Repeat("a", 64))
}

// Replay must match each stanza while decoding the index, so a large
// attacker-controlled index costs the locked selections rather than the index: no
// matching record — duplicate or not — is buffered, and the stanza bound still
// applies to every decoded record.
func TestVerifyIndexEntryMatchesWhileDecoding(t *testing.T) {
	var indexData strings.Builder
	indexData.WriteString(stanza("demo", 42))
	for i := range 1000 {
		indexData.WriteString(stanza(fmt.Sprintf("other%03d", i), int64(i+1)))
	}
	// A duplicate of the locked record is matched per occurrence, not retained.
	indexData.WriteString(stanza("demo", 42))
	data := []byte(indexData.String())
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	entry := lock.Index{Component: "main", Path: "main/binary-amd64/Packages", SHA256: digest, Size: int64(len(data))}
	locked := &lock.Repository{ID: "mirror", Architecture: "amd64", Suite: "resolute"}
	release := &deb.Release{Files: map[string]deb.ReleaseFile{
		entry.Path: {SHA256: digest, Size: int64(len(data))},
	}}
	items := []packageSelection{testSelection("package", "demo", "", 42)}
	remaining := newSelections(items)
	if err := verifyIndexEntry(locked, release, mapBlobs{digest: data}, entry, remaining); err != nil {
		t.Fatal(err)
	}
	if len(remaining.indexed) != 1 {
		t.Fatalf("retained %d indexed payloads, want only the locked selection", len(remaining.indexed))
	}
	if err := remaining.check(items); err != nil {
		t.Fatalf("locked selection reported missing: %v", err)
	}
}
