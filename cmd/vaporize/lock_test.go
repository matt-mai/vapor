package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/clearsign"

	"github.com/matt-mai/vapor/internal/acquire"
	"github.com/matt-mai/vapor/internal/cache"
	"github.com/matt-mai/vapor/internal/retry"
)

func TestFetcherClient_StalledDownloadDoesNotPublish(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"headers", "body"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			const payload = "archive"
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if phase == "body" {
					if _, err := fmt.Fprint(w, payload[:1]); err != nil {
						t.Error(err)
						return
					}
					if err := http.NewResponseController(w).Flush(); err != nil {
						t.Error(err)
						return
					}
				}
				<-req.Context().Done()
			}))
			defer server.Close()

			client, transport := fetcherClient(), lockTransport()
			if client.Timeout <= 0 || transport.ResponseHeaderTimeout <= 0 {
				t.Fatal("lock client requires both response header and total request timeouts")
			}
			client.Transport = transport
			if phase == "headers" {
				transport.ResponseHeaderTimeout = 250 * time.Millisecond
			} else {
				client.Timeout = 250 * time.Millisecond
			}
			fetcher := acquire.HTTPFetcher{Client: client, Policy: retry.Policy{Attempts: 1}}
			store, err := cache.New(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256([]byte(payload))
			digest := hex.EncodeToString(sum[:])
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			err = acquire.Packages(ctx, fetcher, store, []acquire.Package{{
				Name: "pkg", Platform: "linux/amd64", Version: "1", Architecture: "amd64",
				URL: server.URL + "/pkg.deb", SHA256: digest, Size: int64(len(payload)),
			}}, nil)
			if !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
				t.Fatalf("acquire error = %v, context error = %v; want client timeout", err, ctx.Err())
			}
			if phase == "body" && !strings.Contains(err.Error(), "download failed: timed out") {
				t.Fatalf("stalled body is not named as a download timeout: %v", err)
			}
			if store.Has(digest) {
				t.Fatal("incomplete payload was cached")
			}
		})
	}
}

func TestRun_LockAndInspectArtifact(t *testing.T) {
	t.Parallel()
	payload := []byte("artifact payload\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	dir := t.TempDir()
	sum := sha256.Sum256(payload)
	specText := fmt.Sprintf(`version: 1
name: smoke
image: example.invalid/smoke
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  artifacts:
    - name: server
      dest: /app/server
      unpack: false
      sbom: {name: smoke, version: "1.0"}
      sources:
        - platforms: [linux/amd64]
          url: %s/server
          sha256: %s
`, server.URL, hex.EncodeToString(sum[:]))

	specPath := filepath.Join(dir, "image.yaml")
	if err := os.WriteFile(specPath, []byte(specText), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "cache")
	var stdout, stderr bytes.Buffer
	code := run([]string{"lock", "--spec", specPath, "--cache-dir", cacheDir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	lockPath := filepath.Join(dir, "image.lock.yaml")
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stderr.String(), "collect inputs") || !strings.Contains(stderr.String(), "audit cache") {
		t.Fatalf("lock did not report progress: %q", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"inspect", "--lock", lockPath}, &stdout, &stderr); code != 0 {
		t.Fatalf("inspect code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "smoke") || !strings.Contains(stdout.String(), "artifact") {
		t.Fatalf("inspect output=%q", stdout.String())
	}
}

func TestRun_LockDeterministicAndOutputFailure(t *testing.T) {
	t.Parallel()
	payload := []byte("payload")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	dir := t.TempDir()
	sum := sha256.Sum256(payload)

	specPath := filepath.Join(dir, "image.yaml")
	text := fmt.Sprintf(`version: 1
name: deterministic
image: example.invalid/deterministic
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  artifacts:
    - name: payload
      dest: /payload
      unpack: false
      sbom: {name: payload, version: "1"}
      sources:
        - platforms: [linux/amd64]
          url: %s/payload
          sha256: %s
`, server.URL, hex.EncodeToString(sum[:]))
	if err := os.WriteFile(specPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache")}
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("first lock code=%d stderr=%q", code, stderr.String())
	}
	first, err := os.ReadFile(filepath.Join(dir, "image.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("second lock code=%d stderr=%q", code, stderr.String())
	}
	second, err := os.ReadFile(filepath.Join(dir, "image.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("lock output is not deterministic")
	}
	stdout.Reset()
	stderr.Reset()
	blocked := filepath.Join(dir, "missing", "image.lock.yaml")
	if code := run([]string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache"),
		"--output", blocked}, &stdout, &stderr); code != 1 || stdout.Len() != 0 {
		t.Fatalf("output failure code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(blocked), "image.lock.yaml")); !os.IsNotExist(err) {
		t.Fatalf("failed lock wrote output: %v", err)
	}
}

func TestRun_LockRefusesOutputThatIsItsSpec(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specPath := filepath.Join(dir, "image.yaml")
	text := `version: 1
name: aliased
image: example.invalid/aliased
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
`
	if err := os.WriteFile(specPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{
		specPath,
		filepath.Join(dir, ".", "image.yaml"),
		filepath.Join(alias, "image.yaml"),
	} {
		var stdout, stderr bytes.Buffer
		if code := run([]string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache"),
			"--output", output}, &stdout, &stderr); code != 2 || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "a lock cannot replace its input") {
			t.Fatalf("output %q: code=%d stdout=%q stderr=%q", output, code, stdout.String(), stderr.String())
		}
	}
	if data, err := os.ReadFile(specPath); err != nil || string(data) != text {
		t.Fatalf("spec changed: %v %q", err, data)
	}
}

// Every file the specification declares on disk is an input the next lock reads, so
// publishing a lock over one of them removes that input rather than recording a result.
// A catalogue directory counts too: a lock written into one joins the tree the next lock
// records. Like a bundle published over its own lockfile, this is refused as a failed
// operation rather than as a usage error, because the paths are only known once the
// specification is read.
func TestRun_LockRefusesOutputThatIsALocalInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specPath := filepath.Join(dir, "image.yaml")
	text := fmt.Sprintf(`version: 1
name: inputs
image: example.invalid/inputs
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  repositories:
    - name: vendor
      endpoints:
        - platforms: [linux/amd64]
          url: https://vendor.example.invalid/archive
      suites: [stable]
      components: [main]
      trust:
        keys:
          - path: keys/vendor.asc
            fingerprints: [%s]
  catalogues:
    - name: internal
      path: catalogues/internal
      archives:
        vendor: vendor
  artifacts:
    - name: payload
      dest: /payload
      unpack: false
      sbom: {name: payload, version: "1"}
      sources:
        - platforms: [linux/amd64]
          path: files/payload
          sha256: %s
filesystem:
  ca:
    mode: append
    sources: [certs/ca.pem]
vex:
  inputs: [vex/review.json]
`, strings.Repeat("A", 40), strings.Repeat("b", 64))
	if err := os.WriteFile(specPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	targets := map[string]string{
		"trust key": "keys/vendor.asc",
		"catalogue": "catalogues/internal",
		"artifact":  "files/payload",
		"CA bundle": "certs/ca.pem",
		"VEX input": "vex/review.json",
	}
	for name, target := range targets {
		path := filepath.Join(dir, filepath.FromSlash(target))
		contents := []byte("kept: " + name + "\n")
		// A catalogue input is a directory of files; the rest are single files.
		file := path
		if name == "catalogue" {
			file = filepath.Join(path, "chisel.yaml")
		}
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, contents, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, output := range []string{path, filepath.Join(dir, ".", filepath.FromSlash(target)),
			filepath.Join(alias, filepath.FromSlash(target))} {
			var stdout, stderr bytes.Buffer
			if code := run([]string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache"),
				"--output", output}, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), "a lock cannot replace its input") {
				t.Fatalf("%s output %q: code=%d stdout=%q stderr=%q", name, output, code, stdout.String(),
					stderr.String())
			}
		}
		if current, err := os.ReadFile(file); err != nil || !bytes.Equal(current, contents) {
			t.Fatalf("%s changed: %v %q", name, err, current)
		}
		if name != "catalogue" {
			continue
		}
		inside := filepath.Join(path, "image.lock.yaml")
		var stdout, stderr bytes.Buffer
		if code := run([]string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache"),
			"--output", inside}, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "a lock cannot replace its input") {
			t.Fatalf("inside catalogue code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if _, err := os.Stat(inside); !os.IsNotExist(err) {
			t.Fatalf("lock written into the catalogue tree: %v", err)
		}
	}
}

// A catalogue rooted at the specification directory snapshots the whole tree, so a
// lock written anywhere inside it — including the default lock path — would enter the
// next lock's catalogue digest. No declared input is exempt from the refusal; an
// output outside the tree still works.
func TestRun_LockRefusesOutputInsideCatalogueRootedAtSpecDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specDir := filepath.Join(dir, "app")
	if err := os.MkdirAll(specDir, 0o700); err != nil {
		t.Fatal(err)
	}
	entity := testEntity(t)
	keyBuffer := writeTestKey(t, specDir, entity)
	payloadPath := "main/binary-amd64/Packages"
	debBytes := []byte("package payload")
	debSum := sha256.Sum256(debBytes)
	packages := fmt.Sprintf("Package: base-files\nVersion: 26.04\nArchitecture: amd64\nFilename: pool/base-files.deb\nSize: %d\nSHA256: %s\n\n",
		len(debBytes), hex.EncodeToString(debSum[:]))
	packagesSum := sha256.Sum256([]byte(packages))
	release := fmt.Sprintf("Suite: test\nCodename: test\nArchitectures: amd64\nComponents: main\nSHA256:\n %s %d %s\n",
		hex.EncodeToString(packagesSum[:]), len(packages), payloadPath)
	var signed bytes.Buffer
	clearWriter, err := clearsign.Encode(&signed, entity.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, writeErr := clearWriter.Write([]byte(release)); writeErr != nil {
		t.Fatal(writeErr)
	}
	if writeErr := clearWriter.Close(); writeErr != nil {
		t.Fatal(writeErr)
	}
	files := map[string][]byte{
		"/dists/test/InRelease":      signed.Bytes(),
		"/dists/test/" + payloadPath: []byte(packages),
		"/pool/base-files.deb":       debBytes,
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	specPath := filepath.Join(specDir, "image.yaml")
	text := fmt.Sprintf(`version: 1
name: rooted
image: example.invalid/rooted
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  catalogues:
    - name: local
      path: .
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
	if err := os.WriteFile(specPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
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
`, keyID(entity), indentArmor(keyBuffer))
	if err := os.WriteFile(filepath.Join(specDir, "chisel.yaml"), []byte(chisel), 0o600); err != nil {
		t.Fatal(err)
	}
	slicesDir := filepath.Join(specDir, "slices")
	if err := os.MkdirAll(slicesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sdf := `package: base-files
archive: ubuntu
slices:
  data:
    contents:
      /etc/base-files: {text: "fixture\n"}
`
	if err := os.WriteFile(filepath.Join(slicesDir, "base-files.yaml"), []byte(sdf), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(specDir, alias); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "cache")
	// The default output and explicit outputs inside the catalogue tree are refused,
	// whether spelled directly or through a symlinked directory.
	runs := make([][]string, 0, 4)
	runs = append(runs, []string{"lock", "--spec", specPath, "--cache-dir", cacheDir})
	for _, output := range []string{
		filepath.Join(specDir, "image.lock.yaml"),
		filepath.Join(specDir, "nested", "deep.lock.yaml"),
		filepath.Join(alias, "image.lock.yaml"),
	} {
		runs = append(runs, []string{"lock", "--spec", specPath, "--cache-dir", cacheDir, "--output", output})
	}
	for _, args := range runs {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "a lock cannot replace its input") {
			t.Fatalf("args %v: code=%d stdout=%q stderr=%q", args, code, stdout.String(), stderr.String())
		}
	}
	if data, err := os.ReadFile(specPath); err != nil || string(data) != text {
		t.Fatalf("spec changed: %v %q", err, data)
	}
	if _, err := os.Stat(filepath.Join(specDir, "image.lock.yaml")); !os.IsNotExist(err) {
		t.Fatalf("lock written into the spec-dir-rooted catalogue: %v", err)
	}
	// An output outside the declared tree is still allowed and publishes there.
	outside := filepath.Join(dir, "outside.lock.yaml")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"lock", "--spec", specPath, "--cache-dir", cacheDir,
		"--output", outside}, &stdout, &stderr); code != 0 {
		t.Fatalf("outside output code=%d stderr=%q", code, stderr.String())
	}
	if data, err := os.ReadFile(outside); err != nil || !strings.Contains(string(data), "version:") {
		t.Fatalf("outside lock missing: %v %q", err, data)
	}
}

// The preflight guard and the final rename act on one resolved path. An output that
// is a symlink to a file outside the declared inputs resolves to that target, and the
// rename replaces the target, leaving the symlink itself in place.
func TestRun_LockPublishesToResolvedOutputPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specPath := filepath.Join(dir, "image.yaml")
	text := `version: 1
name: resolved
image: example.invalid/resolved
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
`
	if err := os.WriteFile(specPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	targetDir := filepath.Join(dir, "elsewhere")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(targetDir, "lock.yaml")
	if err := os.WriteFile(target, []byte("previous\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.lock.yaml")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache"),
		"--output", link}, &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("output symlink was replaced: %v %v", info, err)
	}
	data, err := os.ReadFile(target)
	if err != nil || !strings.Contains(string(data), "version:") {
		t.Fatalf("resolved target does not hold the lock: %v %q", err, data)
	}
}

// The preflight guard validates the directory the resolved output names at check
// time. A parent replaced after that check but before the pin still resolves
// through the same path — PinnedTo alone would confirm the replacement — so the
// pin must also land on the directory the checks saw.
func TestPinOutputDir_RefusesParentSwappedBeforePin(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	original := filepath.Join(parent, "original")
	moved := filepath.Join(parent, "moved")
	target := filepath.Join(parent, "target")
	if err := os.Mkdir(original, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	options := &lockOptions{output: filepath.Join(original, "image.lock.yaml")}
	checked, err := os.Stat(original)
	if err != nil {
		t.Fatal(err)
	}
	// Replace the checked directory before the pin: move it away and re-point its
	// path at a different directory.
	if err = os.Rename(original, moved); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(target, original); err != nil {
		t.Fatal(err)
	}
	root, err := options.pinOutputDir(original, checked)
	if err == nil {
		_ = root.Close()
		t.Fatal("pin accepted a parent swapped after the checks")
	}
	if !strings.Contains(err.Error(), "changed while pinning") {
		t.Fatalf("unexpected error: %v", err)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("pin touched the swapped-in directory: %v", entries)
	}
}

// Without a swap the pin lands on the checked directory and stays usable.
func TestPinOutputDir_AcceptsUnswappedParent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	checked, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	options := &lockOptions{output: filepath.Join(dir, "image.lock.yaml")}
	root, err := options.pinOutputDir(dir, checked)
	if err != nil {
		t.Fatalf("pin refused an unchanged parent: %v", err)
	}
	_ = root.Close()
}

// The identity check is never skipped. When the parent was absent while the
// output was resolved there is no captured identity to validate against, so a
// directory that appeared under the same path since is refused rather than
// pinned and published into.
func TestPinOutputDir_RefusesParentWithoutCapturedIdentity(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	options := &lockOptions{output: filepath.Join(parent, "image.lock.yaml")}
	root, err := options.pinOutputDir(parent, nil)
	if err == nil {
		_ = root.Close()
		t.Fatal("pin accepted a parent with no captured identity")
	}
	if !strings.Contains(err.Error(), "no captured identity") {
		t.Fatalf("unexpected error: %v", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("pin touched the directory: %v", entries)
	}
}

// The output is resolved exactly once, in resolve, and that resolved path is
// what the spec guard, the alias check and the pinned publication all use — a
// symlinked spelling of the output is never re-resolved later against a
// changed symlink.
func TestResolve_PinsOutputToOneResolvedPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(dir, "image.yaml")
	options := &lockOptions{specPath: specPath, cacheDir: filepath.Join(dir, "cache"),
		output: filepath.Join(alias, "custom.lock.yaml")}
	if err := options.resolve(nil); err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "custom.lock.yaml"); options.output != want {
		t.Fatalf("output = %q, want the single resolved path %q", options.output, want)
	}
	refused := &lockOptions{specPath: specPath, cacheDir: filepath.Join(dir, "cache"),
		output: filepath.Join(alias, "image.yaml")}
	err := refused.resolve(nil)
	if err == nil || !strings.Contains(err.Error(), "a lock cannot replace its input") {
		t.Fatalf("aliased spec output: err=%v, want the spec refusal", err)
	}
}

func TestRun_InspectMissingLock(t *testing.T) {
	t.Parallel()
	var stdout, stderr bytes.Buffer
	if code := run([]string{"inspect", filepath.Join(t.TempDir(), "absent.lock.yaml")}, &stdout, &stderr); code != 1 ||
		stdout.Len() != 0 || !strings.Contains(stderr.String(), "read lock") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestRun_LockSignedRepositoryAndSlices(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	entity := testEntity(t)
	keyBuffer := writeTestKey(t, dir, entity)
	payloadPath := "main/binary-amd64/Packages"
	debBytes := []byte("package payload")
	debSum := sha256.Sum256(debBytes)
	packages := fmt.Sprintf("Package: base-files\nVersion: 26.04\nArchitecture: amd64\nFilename: pool/base-files.deb\nSize: %d\nSHA256: %s\n\n",
		len(debBytes), hex.EncodeToString(debSum[:]))
	packagesSum := sha256.Sum256([]byte(packages))
	release := fmt.Sprintf("Suite: test\nCodename: test\nArchitectures: amd64\nComponents: main\nSHA256:\n %s %d %s\n",
		hex.EncodeToString(packagesSum[:]), len(packages), payloadPath)
	var signed bytes.Buffer
	clearWriter, err := clearsign.Encode(&signed, entity.PrivateKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, writeErr := clearWriter.Write([]byte(release)); writeErr != nil {
		t.Fatal(writeErr)
	}
	if writeErr := clearWriter.Close(); writeErr != nil {
		t.Fatal(writeErr)
	}
	files := map[string][]byte{
		"/dists/test/InRelease":      signed.Bytes(),
		"/dists/test/" + payloadPath: []byte(packages),
		"/pool/base-files.deb":       debBytes,
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	catalogueDir := filepath.Join(dir, "catalogue")
	if writeErr := os.MkdirAll(filepath.Join(catalogueDir, "slices"), 0o700); writeErr != nil {
		t.Fatal(writeErr)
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
	if writeErr := os.WriteFile(filepath.Join(catalogueDir, "chisel.yaml"), []byte(chisel), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	sdf := `package: base-files
archive: ubuntu
slices:
  data:
    contents:
      /etc/base-files: {text: "fixture\n"}
`
	if writeErr := os.WriteFile(filepath.Join(catalogueDir, "slices", "base-files.yaml"), []byte(sdf), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	specText := fmt.Sprintf(`version: 1
name: signed
image: example.invalid/signed
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  catalogues:
    - name: local
      path: ../catalogue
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
          - path: ../keys/test.asc
            fingerprints: [%s]
`, server.URL, hex.EncodeToString(entity.PrimaryKey.Fingerprint))

	// The spec lives in its own directory and names the key, the catalogue and the
	// lock stays beside it, so a trust key declared above the spec is covered.
	specPath := filepath.Join(dir, "app", "image.yaml")
	if mkdirErr := os.MkdirAll(filepath.Dir(specPath), 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	if writeErr := os.WriteFile(specPath, []byte(specText), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"lock", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache")},
		&stdout, &stderr)
	if code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	lockData, err := os.ReadFile(filepath.Join(dir, "app", "image.lock.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lockData), "base-files") || !strings.Contains(string(lockData), "data") {
		t.Fatalf("lock missing slice evidence:\n%s", lockData)
	}
	if !strings.Contains(string(lockData), "path: ../keys/test.asc") {
		t.Fatalf("lock does not record the key above the spec:\n%s", lockData)
	}
}

func TestRun_LockCheckAndDiff(t *testing.T) {
	t.Parallel()
	payload := []byte("check payload\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer server.Close()
	dir := t.TempDir()
	sum := sha256.Sum256(payload)
	specText := fmt.Sprintf(`version: 1
name: check
image: example.invalid/check
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
contents:
  artifacts:
    - name: payload
      dest: /payload
      unpack: false
      sbom: {name: payload, version: "1"}
      sources:
        - platforms: [linux/amd64]
          url: %s/payload
          sha256: %s
`, server.URL, hex.EncodeToString(sum[:]))
	specPath := filepath.Join(dir, "image.yaml")
	if err := os.WriteFile(specPath, []byte(specText), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(dir, "cache")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"lock", "--spec", specPath, "--cache-dir", cacheDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("lock code=%d stderr=%q", code, stderr.String())
	}
	lockPath := filepath.Join(dir, "image.lock.yaml")
	original, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	check := []string{"lock", "--check", "--spec", specPath, "--cache-dir", cacheDir}
	stdout.Reset()
	stderr.Reset()
	if code := run(check, &stdout, &stderr); code != 0 {
		t.Fatalf("check code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"lock", "--diff", "--spec", specPath, "--cache-dir", cacheDir}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "no drift") {
		t.Fatalf("diff code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if code := run([]string{"lock", "--check", "--diff", "--spec", specPath}, &stdout, &stderr); code != 2 {
		t.Fatalf("conflicting flags code=%d", code)
	}

	changed := strings.Replace(specText, "dest: /payload", "dest: /other", 1)
	if writeErr := os.WriteFile(specPath, []byte(changed), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(check, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "lock drift detected") {
		t.Fatalf("drift check code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"lock", "--diff", "--spec", specPath, "--cache-dir", cacheDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("drift diff code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "changed:") || !strings.Contains(stdout.String(), "dest") {
		t.Fatalf("diff output=%q", stdout.String())
	}
	after, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, after) {
		t.Fatal("check/diff changed the lock")
	}
}

func TestRun_LockCheckMissingOrInvalidLock(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specText := `version: 1
name: check
image: example.invalid/check
distro: ubuntu
release: "26.04"
platforms: [linux/amd64]
`
	specPath := filepath.Join(dir, "image.yaml")
	if err := os.WriteFile(specPath, []byte(specText), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"lock", "--check", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache")}, &stdout, &stderr); code != 1 {
		t.Fatalf("missing lock code=%d stderr=%q", code, stderr.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "image.lock.yaml"), []byte("not: a lock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"lock", "--check", "--spec", specPath, "--cache-dir", filepath.Join(dir, "cache")}, &stdout, &stderr); code != 1 {
		t.Fatalf("invalid lock code=%d stderr=%q", code, stderr.String())
	}
}

func TestRun_LockSelectsProviderAndWarns(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	specText := `version: 1
name: provider
image: example.invalid/provider
distro: %s
release: "26.10"
platforms: [linux/amd64]
`
	write := func(name, distro string) string {
		path := filepath.Join(dir, name)
		text := fmt.Sprintf(specText, distro)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"lock", "--spec", write("untested.yaml", "ubuntu"), "--cache-dir", filepath.Join(dir, "cache")},
		&stdout, &stderr)
	if code != 0 {
		t.Fatalf("untested release code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "not a tested baseline") {
		t.Fatalf("lock did not warn about an untested release: %q", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"lock", "--spec", write("unsupported.yaml", "alpine"), "--cache-dir", filepath.Join(dir, "cache")},
		&stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "not supported") {
		t.Fatalf("unsupported distro code=%d stderr=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"lock", "--spec", write("bad-release.yaml", "debian"), "--cache-dir", filepath.Join(dir, "cache")},
		&stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "not a known version number") {
		t.Fatalf("unsupported debian release code=%d stderr=%q", code, stderr.String())
	}
}
