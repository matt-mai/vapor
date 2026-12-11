package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"github.com/matt-mai/vapor/internal/oci"
	"github.com/matt-mai/vapor/internal/ui"
)

// buildFixture publishes a signed repository, a catalogue and one slice, then locks
// it so the test can build from what the lock recorded.
type buildFixture struct {
	dir      string
	specPath string
	lockPath string
	cacheDir string
}

func TestRun_BuildFromLockedInputs(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(fixture.args("build"), &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	if !strings.HasPrefix(strings.TrimSpace(stdout.String()), "sha256:") {
		t.Fatalf("build did not print an index digest: %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "assemble image") {
		t.Fatalf("build did not report its phases: %q", stderr.String())
	}
	// Assembly reports the step before the first platform is built, so its opening line
	// carries no count. A step that first speaks when a platform finishes would open with
	// "1/1" and be replaced by the tick in the same instant, leaving nothing to watch.
	opening := "running [build] [2/3] assemble image"
	if !strings.Contains(stderr.String(), opening+"\n") {
		t.Fatalf("assembly did not open before building: %q", stderr.String())
	}
}

func TestRun_BuildRefusesSliceMissingFromSignedIndex(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	data, err := os.ReadFile(fixture.lockPath)
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(data, []byte("pool/base-files.deb"), []byte("pool/other.deb"), 1)
	if bytes.Equal(data, altered) {
		t.Fatal("fixture lock is missing the slice archive path")
	}
	if err := os.WriteFile(fixture.lockPath, altered, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(fixture.args("build"), &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
		!strings.Contains(stderr.String(), "payload is not present in its authenticated repository index") {
		t.Fatalf("build code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

// firstBlob returns one cached payload, so a test can remove or corrupt it.
func firstBlob(t *testing.T, cacheDir string) string {
	t.Helper()
	var found string
	err := filepath.Walk(cacheDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() || found != "" {
			return nil
		}
		if info.Size() > 0 {
			found = path
		}
		return nil
	})
	if err != nil || found == "" {
		t.Fatalf("cache %q holds no blob: %v", cacheDir, err)
	}
	return found
}

func (f *buildFixture) args(command string) []string {
	return []string{command, "--spec", f.specPath, "--cache-dir", f.cacheDir}
}

func newBuildFixture(t *testing.T) *buildFixture {
	t.Helper()
	dir := t.TempDir()
	entity := testEntity(t)
	keyBuffer := writeTestKey(t, dir, entity)
	payload := fixtureDeb(t, "base-files", "26.04", "fixture\n")
	packages := fmt.Sprintf("Package: base-files\nVersion: 26.04\nArchitecture: amd64\nFilename: pool/base-files.deb\nSize: %d\nSHA256: %s\n\n",
		len(payload), digestOf(payload))
	indexPath := "main/binary-amd64/Packages"
	release := fmt.Sprintf("Suite: test\nCodename: test\nArchitectures: amd64\nComponents: main\nSHA256:\n %s %d %s\n",
		digestOf([]byte(packages)), len(packages), indexPath)
	var signed bytes.Buffer
	clearWriter, err := clearsign.Encode(&signed, entity.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clearWriter.Write([]byte(release)); err != nil {
		t.Fatal(err)
	}
	if err := clearWriter.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"/dists/test/InRelease":    signed.Bytes(),
		"/dists/test/" + indexPath: []byte(packages),
		"/pool/base-files.deb":     payload,
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(server.Close)
	catalogueDir := filepath.Join(dir, "catalogue")
	if err := os.MkdirAll(filepath.Join(catalogueDir, "slices"), 0o700); err != nil {
		t.Fatal(err)
	}
	armorText := indentArmor(keyBuffer)
	keyID := keyID(entity)
	chisel := fmt.Sprintf(`format: v3
maintenance:
  standard: 2026-04-23
  expanded: 2031-05-29
  legacy: 2036-04-23
  end-of-life: 2038-04-27
archives:
  ubuntu:
    version: "26.04"
    suites: [test]
    components: [main]
    priority: 10
    public-keys: [test]
public-keys:
  test:
    id: "%s"
    armor: |
%s
`, keyID, armorText)
	if err := os.WriteFile(filepath.Join(catalogueDir, "chisel.yaml"), []byte(chisel), 0o600); err != nil {
		t.Fatal(err)
	}
	sdf := `package: base-files
archive: ubuntu
slices:
  data:
    contents:
      /etc/base-files: {copy: /etc/base-files}
`
	if err := os.WriteFile(filepath.Join(catalogueDir, "slices", "base-files.yaml"), []byte(sdf), 0o600); err != nil {
		t.Fatal(err)
	}
	specText := fmt.Sprintf(`version: 1
name: built
image: example.invalid/built
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  catalogues:
    - name: local
      path: catalogue
      archives: {ubuntu: main}
  slices:
    - package: base-files
      slice: data
  repositories:
    - name: main
      suites: [test]
      components: [main]
      endpoints:
        - platforms: [linux/amd64]
          url: %s
      trust:
        keys:
          - path: keys/test.asc
            fingerprints: [%s]
`, server.URL, hex.EncodeToString(entity.PrimaryKey.Fingerprint))
	specPath := filepath.Join(dir, "image.yaml")
	if err := os.WriteFile(specPath, []byte(specText), 0o600); err != nil {
		t.Fatal(err)
	}
	return &buildFixture{
		dir: dir, specPath: specPath,
		lockPath: filepath.Join(dir, "image.lock.yaml"),
		cacheDir: filepath.Join(dir, "cache"),
	}
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fixtureDeb assembles a DEB whose data member holds one file, so a build can
// actually extract it.
func fixtureDeb(t *testing.T, name, version, body string) []byte {
	t.Helper()
	return encodeFixtureDeb(t, name, version, "amd64", map[string]string{"etc/base-files": body})
}

func TestRun_BuildWritesLayouts(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	ociDir := filepath.Join(fixture.dir, "out", "image")
	tarball := filepath.Join(fixture.dir, "out", "image.tar")
	stdout.Reset()
	stderr.Reset()
	args := append(fixture.args("build"), "--oci-dir", ociDir, "--tarball", tarball)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "write OCI layout") {
		t.Fatalf("build did not report the export: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "write tarball") {
		t.Fatalf("build did not report the tarball: %q", stderr.String())
	}
	// The count is the steps this build planned: three plus the export it was asked for,
	// so the last step is 4 and no reader waits for a fifth.
	if !strings.Contains(stderr.String(), "[4/4] write tarball") {
		t.Fatalf("export was not the last planned step: %q", stderr.String())
	}
	// index.json also lists the attached statements, so the build index is the blob
	// the printed digest names rather than the file itself.
	buildIndex, err := os.ReadFile(filepath.Join(ociDir, "blobs", "sha256",
		strings.TrimPrefix(strings.TrimSpace(stdout.String()), "sha256:")))
	if err != nil {
		t.Fatal(err)
	}
	if got := "sha256:" + digestOf(buildIndex); got != strings.TrimSpace(stdout.String()) {
		t.Fatalf("printed digest %q does not describe the build index (%s)", stdout.String(), got)
	}
	if info, err := os.Stat(tarball); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("tarball = %v %v", info, err)
	}
}

// TestRun_BuildReportsCompressedLayerBytes pins the closing size to the layer blob a
// registry or a disk holds. The uncompressed tar stream is several times larger, so a
// label that says "uncompressed" over compressed bytes sends the reader to the wrong
// number when they compare the build against what it exports.
func TestRun_BuildReportsCompressedLayerBytes(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	ociDir := filepath.Join(fixture.dir, "out", "image")
	stdout.Reset()
	stderr.Reset()
	if code := run(append(fixture.args("build"), "--oci-dir", ociDir), &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	var index struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(readLayoutBlob(t, ociDir, strings.TrimSpace(stdout.String())), &index); err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Layers []struct {
			Digest string `json:"digest"`
			Size   int64  `json:"size"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(readLayoutBlob(t, ociDir, index.Manifests[0].Digest), &manifest); err != nil {
		t.Fatal(err)
	}
	if len(manifest.Layers) != 1 {
		t.Fatalf("layers = %d, want one", len(manifest.Layers))
	}
	archive, err := gzip.NewReader(bytes.NewReader(readLayoutBlob(t, ociDir, manifest.Layers[0].Digest)))
	if err != nil {
		t.Fatal(err)
	}
	uncompressed, err := io.Copy(io.Discard, archive)
	if err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	compressed := manifest.Layers[0].Size
	// Both renderings must differ, or the assertion below cannot tell the two apart.
	if ui.HumanBytes(compressed) == ui.HumanBytes(uncompressed) {
		t.Fatalf("compressed and uncompressed sizes both render as %s", ui.HumanBytes(compressed))
	}
	if want := "compressed=" + ui.HumanBytes(compressed); !strings.Contains(stderr.String(), want) ||
		strings.Contains(stderr.String(), "uncompressed=") {
		t.Fatalf("build reported %q, want %s", stderr.String(), want)
	}
}

func TestRun_BuildRefusesTarballOverAnInput(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stderr bytes.Buffer
	if code := run(fixture.args("lock"), io.Discard, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	keyPath := filepath.Join(fixture.dir, "signing-key.pem")
	if err := os.WriteFile(keyPath, testPKCS8Key(t), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "inputs")
	if err := os.Symlink(fixture.dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, input := range []struct{ path, named string }{
		{fixture.specPath, "the specification"},
		{fixture.lockPath, "the lock file"},
		{keyPath, "the signing key"},
	} {
		t.Run(filepath.Base(input.path), func(t *testing.T) {
			before, err := os.ReadFile(input.path)
			if err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			dst := filepath.Join(alias, filepath.Base(input.path))
			args := append(fixture.args("build"), "--tarball", dst, "--sign-key", keyPath)
			if code := run(args, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), "would replace "+input.named) {
				t.Fatalf("build code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
			}
			if after, err := os.ReadFile(input.path); err != nil || !bytes.Equal(before, after) {
				t.Fatalf("input changed: %v", err)
			}
		})
	}
}

// A layout directory holding an input is refused too: replacing it would delete the file
// the build just read.
func TestRun_BuildRefusesALayoutHoldingAnInput(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(append(fixture.args("build"), "--oci-dir", fixture.dir), &stdout, &stderr); code != 1 ||
		!strings.Contains(stderr.String(), "would replace a directory holding the specification") {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
}

// The directory export refuses a path that holds the statements the same run writes,
// because replacing it would delete them.
func TestRun_BuildRefusesAnOciDirHoldingTheAttestationsDir(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	ociDir := filepath.Join(fixture.dir, "out")
	args := append(fixture.args("build"), "--oci-dir", ociDir,
		"--attestations-dir", filepath.Join(ociDir, "statements"))
	if code := run(args, &stdout, &stderr); code != 1 ||
		!strings.Contains(stderr.String(), "must not replace the directory --attestations-dir writes into") {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
}

func TestRun_BuildRefusesDuplicateSinks(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	target := filepath.Join(t.TempDir(), "same")
	if code := run([]string{"build", "--oci-dir", target, "--tarball", target}, &stdout, &stderr); code != 1 {
		t.Fatalf("duplicate sinks code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "different destinations") {
		t.Fatalf("duplicate sinks reported %q", stderr.String())
	}
}

// A second build to the same paths replaces the layout the first one wrote, so a repeated
// command needs no cleanup in between.
func TestRun_BuildReplacesAPreviousLayout(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	ociDir := filepath.Join(fixture.dir, "out")
	for attempt := 1; attempt <= 2; attempt++ {
		stdout.Reset()
		stderr.Reset()
		if code := run(append(fixture.args("build"), "--oci-dir", ociDir), &stdout, &stderr); code != 0 {
			t.Fatalf("build %d code=%d stderr=%q", attempt, code, stderr.String())
		}
		if _, err := os.Lstat(filepath.Join(ociDir, "index.json")); err != nil {
			t.Fatalf("build %d left no layout: %v", attempt, err)
		}
	}
	entries, err := os.ReadDir(fixture.dir)
	if err != nil {
		t.Fatal(err)
	}
	layouts := 0
	for _, entry := range entries {
		if entry.Name() == "out" {
			layouts++
		}
		if strings.HasPrefix(entry.Name(), ".vapor-") {
			t.Fatalf("replaced export left %q behind", entry.Name())
		}
	}
	if layouts != 1 {
		t.Fatalf("layout directories = %d, want 1", layouts)
	}
}

// TestRun_BuildAttachesStatements checks that a build attaches the metadata the
// specification enabled and writes the same bytes when asked for a directory.
func TestRun_BuildAttachesStatements(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	ociDir := filepath.Join(fixture.dir, "out", "image")
	attestationsDir := filepath.Join(fixture.dir, "out", "attestations")
	stdout.Reset()
	stderr.Reset()
	args := append(fixture.args("build"), "--oci-dir", ociDir, "--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "render attestations") {
		t.Fatalf("build did not report rendering: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "attestations=spdx,provenance") {
		t.Fatalf("build did not list the attached statements: %q", stderr.String())
	}
	indexJSON, err := os.ReadFile(filepath.Join(ociDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Manifests []struct {
			Digest       string            `json:"digest"`
			ArtifactType string            `json:"artifactType"`
			Annotations  map[string]string `json:"annotations"`
		} `json:"manifests"`
	}
	if unmarshalErr := json.Unmarshal(indexJSON, &index); unmarshalErr != nil {
		t.Fatal(unmarshalErr)
	}
	attached := 0
	for _, descriptor := range index.Manifests {
		if descriptor.ArtifactType == "" {
			continue
		}
		attached++
	}
	if attached != 2 {
		t.Fatalf("index lists %d attachments, want 2 (spdx and provenance)", attached)
	}
	files, err := os.ReadDir(filepath.Join(attestationsDir, "example.invalid%2Fbuilt"))
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(files))
	for _, file := range files {
		names = append(names, file.Name())
	}
	slices.Sort(names)
	want := []string{
		"linux-amd64-provenance.json",
		"linux-amd64-spdx.json",
	}
	if !slices.Equal(names, want) {
		t.Fatalf("attestation files = %v, want %v", names, want)
	}
	for _, name := range names {
		body, err := os.ReadFile(filepath.Join(attestationsDir, "example.invalid%2Fbuilt", name))
		if err != nil {
			t.Fatal(err)
		}
		document := map[string]any{}
		if err := json.Unmarshal(body, &document); err != nil {
			t.Fatalf("%s is not JSON: %v", name, err)
		}
		if _, wrapped := document["_type"]; wrapped {
			t.Fatalf("%s is an in-toto statement, want the bare document", name)
		}
		// A bare document stands on its own: SPDX states its version, provenance
		// states its build definition.
		if strings.HasSuffix(name, "-spdx.json") && document["spdxVersion"] != "SPDX-2.3" {
			t.Fatalf("%s spdxVersion = %v", name, document["spdxVersion"])
		}
		if strings.HasSuffix(name, "-provenance.json") {
			if _, ok := document["buildDefinition"].(map[string]any); !ok {
				t.Fatalf("%s has no buildDefinition", name)
			}
		}
	}
}

// TestRun_BuildAttachesNothingForADisabledSBOM checks that switching SPDX off leaves
// provenance in place, so the two formats are independent.
func TestRun_BuildAttachesNothingForADisabledSBOM(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	body, err := os.ReadFile(fixture.specPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixture.specPath, append(body,
		[]byte("\nsbom:\n  enabled: false\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	ociDir := filepath.Join(fixture.dir, "out", "image")
	stdout.Reset()
	stderr.Reset()
	if code := run(append(fixture.args("build"), "--oci-dir", ociDir), &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "attestations=provenance ") {
		t.Fatalf("build listed %q", stderr.String())
	}
}

// TestRun_BuildRefusesAnUnreadableStatementInput checks that a broken VEX input stops
// the build before anything is written.
func TestRun_BuildRefusesAnUnreadableStatementInput(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	if err := os.RemoveAll(fixture.cacheDir); err != nil {
		t.Fatal(err)
	}
	ociDir := filepath.Join(fixture.dir, "out", "image")
	stdout.Reset()
	stderr.Reset()
	if code := run(append(fixture.args("build"), "--oci-dir", ociDir), &stdout, &stderr); code != 1 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	if _, err := os.Stat(ociDir); err == nil {
		t.Fatal("a failed build left a layout behind")
	}
}

// TestRun_BuildSignsAttachedStatements checks that --sign-key wraps every attachment in a
// DSSE envelope and that both descriptors in the image say so: a media-type-aware reader
// would skip or misparse a bare in-toto label on an envelope. The directory output stays
// a bare document, because a scanner reads it and a signature covers the attachment.
func TestRun_BuildSignsAttachedStatements(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	keyPath := filepath.Join(fixture.dir, "signing.pem")
	if err := os.WriteFile(keyPath, testPKCS8Key(t), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	ociDir := filepath.Join(fixture.dir, "out", "image")
	attestationsDir := filepath.Join(fixture.dir, "out", "attestations")
	stdout.Reset()
	stderr.Reset()
	args := append(fixture.args("build"), "--oci-dir", ociDir, "--sign-key", keyPath,
		"--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	files, err := os.ReadDir(filepath.Join(attestationsDir, "example.invalid%2Fbuilt"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 2 {
		t.Fatalf("attestation files = %d, want 2", len(files))
	}
	for _, file := range files {
		body, err := os.ReadFile(filepath.Join(attestationsDir, "example.invalid%2Fbuilt", file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if _, wrapped := documentOf(t, body)["payloadType"]; wrapped {
			t.Fatalf("%s is a DSSE envelope, want the bare document", file.Name())
		}
		kind := strings.TrimSuffix(file.Name()[strings.LastIndex(file.Name(), "-")+1:],
			".json")
		descriptor, layer := attachmentMediaTypes(t, ociDir, kind)
		if descriptor != oci.MediaTypeDSSE || layer != oci.MediaTypeDSSE {
			t.Fatalf("%s descriptors say %q and %q, want the DSSE envelope",
				file.Name(), descriptor, layer)
		}
	}
}

// documentOf decodes a JSON object from an attestation file so a test can assert on it.
func documentOf(t *testing.T, body []byte) map[string]any {
	t.Helper()
	document := map[string]any{}
	if err := json.Unmarshal(body, &document); err != nil {
		t.Fatalf("decode attestation: %v", err)
	}
	return document
}

// attachmentMediaTypes returns the media type the index uses for the attachment of one
// kind and the media type its layer carries, so a signed image can be checked to label
// the envelope as an envelope everywhere a consumer reads.
func attachmentMediaTypes(t *testing.T, ociDir, kind string) (string, string) {
	t.Helper()
	indexJSON, err := os.ReadFile(filepath.Join(ociDir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	var index struct {
		Manifests []struct {
			Digest       string `json:"digest"`
			ArtifactType string `json:"artifactType"`
		} `json:"manifests"`
	}
	if err := json.Unmarshal(indexJSON, &index); err != nil {
		t.Fatal(err)
	}
	for _, descriptor := range index.Manifests {
		body, err := os.ReadFile(filepath.Join(ociDir, "blobs", "sha256",
			strings.TrimPrefix(descriptor.Digest, "sha256:")))
		if err != nil {
			t.Fatal(err)
		}
		var manifest struct {
			ArtifactType string `json:"artifactType"`
			Layers       []struct {
				MediaType   string            `json:"mediaType"`
				Annotations map[string]string `json:"annotations"`
			} `json:"layers"`
		}
		if err := json.Unmarshal(body, &manifest); err != nil {
			t.Fatal(err)
		}
		if len(manifest.Layers) == 1 &&
			manifest.Layers[0].Annotations["org.opencontainers.image.title"] ==
				kind+".json" {
			return descriptor.ArtifactType, manifest.Layers[0].MediaType
		}
	}
	t.Fatalf("the image lists no %s attachment", kind)
	return "", ""
}

// testPKCS8Key writes one Ed25519 private key as the PEM file --sign-key expects.
func testPKCS8Key(t *testing.T) []byte {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
}

// TestRun_BuildRetiresAWithdrawnStatement checks that reuse of an attestations
// directory does not leave a claim behind. A VEX statement the previous build wrote is
// removed when this build writes none, while a file this image cannot have produced is
// left for its owner.
func TestRun_BuildRetiresAWithdrawnStatement(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	attestationsDir := filepath.Join(fixture.dir, "out", "attestations")
	stdout.Reset()
	stderr.Reset()
	args := append(fixture.args("build"), "--oci-dir", filepath.Join(fixture.dir, "out", "first"),
		"--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	dir := filepath.Join(attestationsDir, "example.invalid%2Fbuilt")
	for name, body := range map[string]string{
		// A statement the previous build of this image withdrew.
		"linux-amd64-vex.json": "{}",
		// A file a scan or a person left in the image's own directory.
		"scan.json": "{}",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	foreignDir := filepath.Join(attestationsDir, "example.invalid%2Fbuilt-extra")
	if err := os.MkdirAll(foreignDir, 0o750); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(foreignDir, "linux-amd64-vex.json")
	if err := os.WriteFile(foreign, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	args = append(fixture.args("build"), "--oci-dir", filepath.Join(fixture.dir, "out", "second"),
		"--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "linux-amd64-vex.json")); !os.IsNotExist(err) {
		t.Fatalf("withdrawn VEX statement still in the directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "scan.json")); err != nil {
		t.Fatalf("a file this build cannot have written was removed: %v", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("another image's statement was touched: %v", err)
	}
}

// TestAttestationImageDirIsUnambiguous checks that the file names of two different
// images never land in one directory. Both the separator a name uses and the escape
// character are encoded, so a slash and a dash cannot both become a dash, and a name
// holding an escape sequence cannot decode into another name.
func TestAttestationImageDirIsUnambiguous(t *testing.T) {
	t.Parallel()
	names := []string{
		"example.invalid/built", "example.invalid/built-extra", "example.invalid/built/extra",
		"example.invalid:5000/built", "example.invalid/5000/built",
		"example.invalid%2Fbuilt", "example.invalid%252Fbuilt",
	}
	seen := make(map[string]string, len(names))
	for _, name := range names {
		dir := attestationImageDir(name)
		if other, taken := seen[dir]; taken {
			t.Fatalf("%q and %q share the directory %q", name, other, dir)
		}
		// A name that reaches a directory without a separator cell cannot escape it.
		if strings.ContainsAny(dir, `/\`) || dir == "." || dir == ".." {
			t.Fatalf("%q becomes the unsafe directory %q", name, dir)
		}
		seen[dir] = name
	}
}

// TestAttestationImageDirFitsTheNameLimit checks that an image name too long for one
// directory cell still gets a directory: the encoding keeps a readable prefix and the
// digest of the full name, stays within the file system's name limit, and never lands
// on the directory of a short name or of another long name.
func TestAttestationImageDirFitsTheNameLimit(t *testing.T) {
	t.Parallel()
	// Valid as a repository (under 255 characters), but its encoding triples every
	// separator and exceeds the file system's name limit.
	long := "example.invalid/" + strings.Repeat("a/", 100) + "a"
	dir := attestationImageDir(long)
	if len(dir) > 255 {
		t.Fatalf("directory name is %d bytes, want at most 255", len(dir))
	}
	if strings.ContainsAny(dir, `/\\`) || dir == "." || dir == ".." {
		t.Fatalf("long name becomes the unsafe directory %q", dir)
	}
	if !strings.HasPrefix(dir, "example.invalid%2F") {
		t.Fatalf("long name loses its readable prefix: %q", dir)
	}
	if dir != attestationImageDir(long) {
		t.Fatalf("directory name of a long name is not deterministic")
	}
	other := "example.invalid/" + strings.Repeat("a/", 99) + "b/a"
	if attestationImageDir(other) == dir {
		t.Fatalf("two long names share the directory %q", dir)
	}
	// The digest form carries '=', which no encoded short name can hold.
	short := attestationImageDir("example.invalid/built")
	if !strings.Contains(dir, "=") || strings.Contains(short, "=") || short == dir {
		t.Fatalf("long-name directory %q can collide with short-name directory %q", dir, short)
	}
}

// TestRun_BuildRefusesASymlinkedImageDirectory checks that a symlink planted at the
// image's own directory is refused instead of followed: the build fails, and neither
// a write nor the retirement of stale statements reaches the link's target.
func TestRun_BuildRefusesASymlinkedImageDirectory(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	attestationsDir := filepath.Join(fixture.dir, "out", "attestations")
	stdout.Reset()
	stderr.Reset()
	args := append(fixture.args("build"), "--oci-dir", filepath.Join(fixture.dir, "out", "first"),
		"--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	dir := filepath.Join(attestationsDir, "example.invalid%2Fbuilt")
	// A foreign directory holding a statement this build could have written, so a
	// followed symlink would both write into it and retire from it.
	foreign := t.TempDir()
	stale := filepath.Join(foreign, "linux-amd64-vex.json")
	if err := os.WriteFile(stale, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, dir); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	args = append(fixture.args("build"), "--oci-dir", filepath.Join(fixture.dir, "out", "second"),
		"--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code == 0 {
		t.Fatalf("build through a symlinked image directory succeeded: stdout=%q", stdout.String())
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the planted symlink was replaced: mode=%v err=%v", info.Mode(), err)
	}
	if body, readErr := os.ReadFile(stale); readErr != nil || string(body) != "{}" {
		t.Fatalf("the link target's statement was touched: body=%q err=%v", body, readErr)
	}
	entries, err := os.ReadDir(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("the link target holds %d entries, want only the stale statement", len(entries))
	}
}

// TestRun_BuildWritesALongImageName checks that an image name whose encoding exceeds
// the file system's name limit still gets its statements written, into the digest
// named directory that stands in for it.
func TestRun_BuildWritesALongImageName(t *testing.T) {
	t.Parallel()
	fixture := newBuildFixture(t)
	long := "example.invalid/" + strings.Repeat("a/", 100) + "a"
	rewriteImage(t, fixture.specPath, long)
	var stdout, stderr bytes.Buffer
	if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	attestationsDir := filepath.Join(fixture.dir, "out", "attestations")
	stdout.Reset()
	stderr.Reset()
	args := append(fixture.args("build"), "--oci-dir", filepath.Join(fixture.dir, "out", "oci"),
		"--attestations-dir", attestationsDir)
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("build code=%d stderr=%q", code, stderr.String())
	}
	dir := filepath.Join(attestationsDir, attestationImageDir(long))
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		t.Fatalf("attestations directory for the long name: info=%v err=%v", info, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatalf("no statements written for the long image name into %q", dir)
	}
}

// TestRun_BuildKeepsAnotherImagesStatements is the shared-directory case. Two images
// are built into one attestations directory, one of them named as an extension of the
// other, and neither build removes or replaces a file of the other.
func TestRun_BuildKeepsAnotherImagesStatements(t *testing.T) {
	t.Parallel()
	attestationsDir := filepath.Join(t.TempDir(), "attestations")
	first := newBuildFixture(t)
	second := newBuildFixture(t)
	rewriteImage(t, second.specPath, "example.invalid/built-extra")
	var stdout, stderr bytes.Buffer
	// The longer name goes first: a build that retires by prefix only removes files of the
	// shorter name when it runs last.
	for position, fixture := range []*buildFixture{second, first} {
		if code := run(fixture.args("lock"), &stdout, &stderr); code != 0 {
			t.Fatalf("lock %d code=%d stderr=%q", position, code, stderr.String())
		}
		stdout.Reset()
		stderr.Reset()
		args := append(fixture.args("build"),
			"--oci-dir", filepath.Join(fixture.dir, "out"),
			"--attestations-dir", attestationsDir)
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("build %d code=%d stderr=%q", position, code, stderr.String())
		}
	}
	written := map[string][]string{
		"example.invalid%2Fbuilt":       {"linux-amd64-provenance.json", "linux-amd64-spdx.json"},
		"example.invalid%2Fbuilt-extra": {"linux-amd64-provenance.json", "linux-amd64-spdx.json"},
	}
	for dir, names := range written {
		entries, err := os.ReadDir(filepath.Join(attestationsDir, dir))
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		found := make([]string, 0, len(entries))
		for _, entry := range entries {
			found = append(found, entry.Name())
		}
		slices.Sort(found)
		if !slices.Equal(found, names) {
			t.Fatalf("%s holds %v, want %v", dir, found, names)
		}
	}
}

// rewriteImage replaces the image a fixture's specification declares, so two fixtures
// can build images that differ only by name into one attestations directory.
func rewriteImage(t *testing.T, path, image string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(data), "image: example.invalid/built", "image: "+image, 1)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}
