package locking

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/matt-mai/vapor/internal/catalogue"
	"github.com/matt-mai/vapor/internal/distro/deb"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

func TestAuditCountsVerifiedBytes(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	local := store.add("key")
	catalogueBlob := store.add("tree")
	tree, err := catalogue.NewTree([]catalogue.Entry{{
		Path: "chisel.yaml", Kind: catalogue.KindFile, SHA256: catalogueBlob.digest, Size: catalogueBlob.size,
	}})
	if err != nil {
		t.Fatal(err)
	}
	treeDigest, err := tree.Digest()
	if err != nil {
		t.Fatal(err)
	}
	artifact := store.add("artifact")
	artifactARM := store.add("artifact-arm")
	lockfile := &lock.Lockfile{
		LocalInputs: []lock.LocalInput{{Role: "trust-key", Path: "key.asc", SHA256: local.digest, Size: local.size}},
		Catalogues: []lock.Catalogue{{
			Name: "custom", Tree: treeDigest,
			Manifest: []lock.CatalogueEntry{{
				Path: "chisel.yaml", Kind: string(catalogue.KindFile), SHA256: catalogueBlob.digest, Size: catalogueBlob.size,
			}},
		}},
		Artifacts: []lock.Artifact{
			{Name: "server", SHA256: artifact.digest, Size: artifact.size},
			{Name: "server", SHA256: artifactARM.digest, Size: artifactARM.size},
		},
	}
	stats, err := AuditWithPolicy(t.Context(), lockfile, store, nil)
	if err != nil {
		t.Fatal(err)
	}
	if stats.Packages != 0 {
		t.Fatalf("packages = %d", stats.Packages)
	}
	want := local.size + catalogueBlob.size + artifact.size + artifactARM.size
	if stats.VerifiedBytes != want {
		t.Fatalf("verified bytes = %d, want %d", stats.VerifiedBytes, want)
	}
}

// auditBlobs is audit without the repository verification, which these payload cases
// do not need.
func auditBlobs(ctx context.Context, lockfile *lock.Lockfile, store BlobStore, stats *Stats) error {
	blobs, err := Blobs(lockfile)
	if err != nil {
		return err
	}
	for i := range blobs {
		if err := auditBlob(ctx, store, &blobs[i], stats); err != nil {
			return err
		}
	}
	return nil
}

func TestAuditPayloadsChecksCachedBytes(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	pkg := store.add("package")
	pkgARM := store.add("package-arm")
	slice := store.add("slice")
	lockfile := &lock.Lockfile{
		Packages: []lock.Package{
			{Name: "openssl", Version: "3.0", Architecture: "amd64", Repository: "repo",
				Content: lock.Content{Path: "pool/openssl.deb", SHA256: pkg.digest, Size: pkg.size}},
			{Name: "openssl", Version: "3.0", Architecture: "arm64", Repository: "repo",
				Content: lock.Content{Path: "pool/openssl.deb", SHA256: pkgARM.digest, Size: pkgARM.size}},
		},
		Slices: []lock.Slice{{
			Package: "base-files", Version: "1", Architecture: "all", Repository: "repo",
			Content: lock.Content{Path: "pool/base-files.deb", SHA256: slice.digest, Size: slice.size},
		}},
	}
	stats := Stats{Packages: len(lockfile.Packages)}
	if err := auditBlobs(t.Context(), lockfile, store, &stats); err != nil {
		t.Fatal(err)
	}
	if stats.VerifiedBytes != pkg.size+pkgARM.size+slice.size {
		t.Fatalf("verified bytes = %d", stats.VerifiedBytes)
	}
	lockfile.Slices[0].Content.Size++
	if err := auditBlobs(t.Context(), lockfile, store, &stats); err == nil {
		t.Fatal("audit accepted a slice archive with the wrong size")
	}
	lockfile.Slices[0].Content.Size--
	delete(store.blobs, pkg.digest)
	if err := auditBlobs(t.Context(), lockfile, store, &stats); err == nil {
		t.Fatal("audit accepted missing package bytes")
	}
}

func TestAuditValidation(t *testing.T) {
	t.Parallel()
	if _, err := AuditWithPolicy(t.Context(), nil, newMemoryStore(), nil); err == nil {
		t.Fatal("nil lock accepted")
	}
	if _, err := AuditWithPolicy(t.Context(), &lock.Lockfile{}, nil, nil); err == nil {
		t.Fatal("nil store accepted")
	}
}

func TestAuditStopsOnCanceledContext(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	local := store.add("key")
	lockfile := &lock.Lockfile{LocalInputs: []lock.LocalInput{{
		Role: "trust-key", Path: "key.asc", SHA256: local.digest, Size: local.size,
	}}}
	ctx, cancel := context.WithCancel(t.Context())
	if _, err := AuditWithPolicy(ctx, lockfile, cancelingStore{store: store, cancel: cancel}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled audit error = %v, want context.Canceled", err)
	}
}

// cancelingStore cancels the audit while the first blob is open.
type cancelingStore struct {
	store  *memoryStore
	cancel context.CancelFunc
}

func (s cancelingStore) Open(digest string, size int64) (io.ReadCloser, error) {
	reader, err := s.store.Open(digest, size)
	s.cancel()
	return reader, err
}

// TestAuditStopsWhenCanceledDuringRepositoryVerification cancels the context while
// repository evidence is being replayed. Repository verification does not watch the
// context and repository blobs are only counted afterwards, so only the final
// cancellation check reports the cancellation instead of a successful audit.
func TestAuditStopsWhenCanceledDuringRepositoryVerification(t *testing.T) {
	t.Parallel()
	entity, err := openpgp.NewEntity("Vapor Audit", "", "audit@example.invalid",
		&packet.Config{Algorithm: packet.PubKeyAlgoEd25519})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	validity := "Thu, 01 Jan 2004 00:00:00 UTC"
	store := newMemoryStore()
	key := store.addBytes(armoredPublicKey(t, entity))
	index := store.addBytes(gzippedIndex(t))
	release := store.addBytes(clearsignedRelease(t, entity, fmt.Appendf(nil, `Origin: Debian
Label: Debian
Suite: resolute
Version: 26.04
Codename: resolute
Date: Thu, 23 Apr 2026 17:07:15 UTC
Valid-Until: %s
Architectures: amd64 arm64
Components: main restricted
SHA256:
 %s %d main/binary-amd64/Packages.gz
`, validity, index.digest, index.size)))
	lockfile := &lock.Lockfile{Repositories: []lock.Repository{{
		ID:           "ubuntu-resolute-amd64",
		Name:         "ubuntu",
		Architecture: "amd64",
		Suite:        "resolute",
		Trust: lock.RepositoryTrust{Keys: []lock.RepositoryKey{{
			Fingerprint: fingerprint,
			Path:        "keys/ubuntu.asc",
			SHA256:      key.digest,
			Size:        key.size,
		}}},
		Release: lock.RepositoryRelease{
			Format:     deb.ReleaseFormatInRelease,
			Path:       "dists/resolute/InRelease",
			SHA256:     release.digest,
			Size:       release.size,
			ValidUntil: &validity,
			Signers:    []string{fingerprint},
		},
		Indexes: []lock.Index{{
			Component: "main",
			Path:      "main/binary-amd64/Packages.gz",
			SHA256:    index.digest,
			Size:      index.size,
		}},
	}}}
	ctx, cancel := context.WithCancel(t.Context())
	if _, err := AuditWithPolicy(ctx, lockfile, cancelingStore{store: store, cancel: cancel}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled audit error = %v, want context.Canceled", err)
	}
}

func (s *memoryStore) addBytes(data []byte) storedBlob {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	s.blobs[digest] = data
	return storedBlob{digest: digest, size: int64(len(data)), data: data}
}

func armoredPublicKey(t *testing.T, entity *openpgp.Entity) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := armor.Encode(&buffer, openpgp.PublicKeyType, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := entity.Serialize(writer); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func clearsignedRelease(t *testing.T, entity *openpgp.Entity, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := clearsign.Encode(&buffer, entity.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func gzippedIndex(t *testing.T) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write([]byte(`Package: demo
Version: 1.0-1
Architecture: amd64
Filename: pool/main/d/demo/demo_1.0-1_amd64.deb
Size: 42
SHA256: ` + strings.Repeat("a", 64) + `

`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestAuditRepositorySizes(t *testing.T) {
	t.Parallel()
	repository := &lock.Repository{
		Trust: lock.RepositoryTrust{Keys: []lock.RepositoryKey{{Size: 3}}},
		Release: lock.RepositoryRelease{
			Size:      5,
			Signature: &lock.Content{Size: 7},
		},
		Indexes: []lock.Index{{Size: 11}},
	}
	stats := Stats{}
	for _, blob := range repositoryBlobs(repository) {
		if blob.Read {
			t.Fatalf("repository blob %q is read again", blob.Label)
		}
		if err := addBytes(&stats.VerifiedBytes, blob.Size); err != nil {
			t.Fatal(err)
		}
	}
	if stats.VerifiedBytes != 26 {
		t.Fatalf("verified bytes = %d", stats.VerifiedBytes)
	}
}

func TestAddBytesRejectsInvalidSizes(t *testing.T) {
	t.Parallel()
	total := int64(0)
	if err := addBytes(&total, -1); err == nil {
		t.Fatal("negative size accepted")
	}
	total = math.MaxInt64
	if err := addBytes(&total, 1); err == nil {
		t.Fatal("overflow accepted")
	}
}

func TestAuditRejectsSizeMismatch(t *testing.T) {
	t.Parallel()
	lockfile := &lock.Lockfile{LocalInputs: []lock.LocalInput{{
		Role: "ca", Path: "ca.pem", SHA256: strings.Repeat("a", 64), Size: 1,
	}}}
	if _, err := AuditWithPolicy(t.Context(), lockfile, oversizedStore{}, nil); err == nil {
		t.Fatal("oversized blob accepted")
	}
}

type failingStore struct {
	err error
}

func (s failingStore) Open(string, int64) (io.ReadCloser, error) { return nil, s.err }

func TestReadBlobHidesStoreDetails(t *testing.T) {
	t.Parallel()
	pathErr := &fs.PathError{Op: "open", Path: "/secret/cache/path", Err: fs.ErrNotExist}
	var total int64
	err := readBlob(t.Context(), failingStore{err: pathErr}, "digest", 1, &total)
	if err == nil {
		t.Fatal("missing blob accepted")
	}
	if strings.Contains(err.Error(), "/secret") {
		t.Fatalf("error exposed store path: %v", err)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("cause was not preserved: %v", err)
	}
}

func TestAuditRejectsIncompleteCatalogueManifest(t *testing.T) {
	t.Parallel()
	store := newMemoryStore()
	blob := store.add("tree")
	tree, err := catalogue.NewTree([]catalogue.Entry{{
		Path: "chisel.yaml", Kind: catalogue.KindFile, SHA256: blob.digest, Size: blob.size,
	}})
	if err != nil {
		t.Fatal(err)
	}
	digest, err := tree.Digest()
	if err != nil {
		t.Fatal(err)
	}
	manifest := []lock.CatalogueEntry{{Path: "chisel.yaml", Kind: string(catalogue.KindFile), SHA256: blob.digest, Size: blob.size}}
	if _, err = AuditWithPolicy(t.Context(), &lock.Lockfile{Catalogues: []lock.Catalogue{{Name: "local", Tree: digest}}}, store, nil); err == nil {
		t.Fatal("catalogue without a manifest was accepted")
	}
	if _, err = AuditWithPolicy(t.Context(), &lock.Lockfile{Catalogues: []lock.Catalogue{{
		Name: "local", Tree: digest, Manifest: []lock.CatalogueEntry{{Path: "chisel.yaml", Kind: string(catalogue.KindFile)}},
	}}}, store, nil); err == nil {
		t.Fatal("manifest mismatch was accepted")
	}
	missing := newMemoryStore()
	if _, err = AuditWithPolicy(t.Context(), &lock.Lockfile{Catalogues: []lock.Catalogue{{
		Name: "local", Tree: digest, Manifest: manifest,
	}}}, missing, nil); err == nil {
		t.Fatal("missing catalogue blob was accepted")
	}
}
