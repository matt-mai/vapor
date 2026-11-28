package attest_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/attest"
	"github.com/matt-mai/vapor/internal/schema/lock"
	"github.com/matt-mai/vapor/internal/vfs"
)

// A vendored module is a package a payload carries rather than the payload itself. The
// lock names the payload and nothing inside it, so these tests pin the claims a document
// makes about what a payload happens to contain.

// newVendoredFixture builds a tree holding one deb's payload with an npm tree inside it,
// which is the shape both real images have.

func newVendoredFixture(t *testing.T) *attest.SBOMInput {
	t.Helper()
	tree := vfs.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	const deb = "pool/main/n/nodejs/nodejs.deb"
	must(tree.Dir("/usr/lib/node_modules", vfs.Attrs{Mode: 0o755,
		Origin: vfs.Origin{Package: "nodejs", Path: deb}}))
	// glob 10.5.0, a module the deb carries.
	must(tree.Dir("/usr/lib/node_modules/npm/node_modules/glob", vfs.Attrs{Mode: 0o755}))
	must(tree.File("/usr/lib/node_modules/npm/node_modules/glob/package.json",
		[]byte(`{"name":"glob","version":"10.5.0"}`), vfs.Attrs{Mode: 0o644,
			Origin: vfs.Origin{Package: "nodejs", Path: deb}}))
	must(tree.File("/usr/lib/node_modules/npm/node_modules/glob/index.js", []byte("glob"),
		vfs.Attrs{Mode: 0o644, Origin: vfs.Origin{Package: "nodejs", Path: deb}}))
	// The same module at a second path in a different version: one package each, not one
	// package with the second version winning.
	must(tree.Dir("/usr/lib/node_modules/npm/node_modules/pacote", vfs.Attrs{Mode: 0o755}))
	must(tree.File("/usr/lib/node_modules/npm/node_modules/pacote/package.json",
		[]byte(`{"name":"pacote","version":"20.0.1"}`), vfs.Attrs{Mode: 0o644,
			Origin: vfs.Origin{Package: "nodejs", Path: deb}}))
	must(tree.Dir("/usr/lib/node_modules/x/node_modules/pacote", vfs.Attrs{Mode: 0o755}))
	must(tree.File("/usr/lib/node_modules/x/node_modules/pacote/package.json",
		[]byte(`{"name":"pacote","version":"19.0.2"}`), vfs.Attrs{Mode: 0o644,
			Origin: vfs.Origin{Package: "nodejs", Path: deb}}))
	// A project manifest with no version is a build input, not an installed module.
	must(tree.Dir("/app", vfs.Attrs{Mode: 0o755}))
	must(tree.File("/app/package.json", []byte(`{"name":"my-app","private":true}`),
		vfs.Attrs{Mode: 0o644, Origin: vfs.Origin{Path: "filesystem.paths"}}))

	input := &attest.SBOMInput{
		Name: "vendored-image", Platform: "linux/amd64",
		Subject: "sha256:" + strings.Repeat("ab", 32),
		Distro:  "ubuntu", Release: "26.04",
		Packages: []lock.Package{{Platform: "linux/amd64", Name: "nodejs",
			Version: "22.23.5-1nodesource1", Architecture: "amd64",
			Content: lock.Content{Path: "pool/main/n/nodejs/nodejs.deb",
				SHA256: strings.Repeat("cd", 32), Size: 4096}}},
		Tree: tree,
	}
	return input
}

// documents renders the platform's SPDX document as a decoded object.
func documents(t *testing.T, input *attest.SBOMInput) map[string]any {
	t.Helper()
	payload, err := attest.SPDX(input)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(payload, &document); err != nil {
		t.Fatal(err)
	}
	return document
}

// packagesNamed lists the packages a document states, by name.
func packagesNamed(t *testing.T, document map[string]any, name string) []map[string]any {
	t.Helper()
	found := make([]map[string]any, 0)
	for _, entry := range document["packages"].([]any) {
		current := entry.(map[string]any)
		if current["name"] == name {
			found = append(found, current)
		}
	}
	return found
}

// locatorOf returns the package URL a document states for a package.
func locatorOf(t *testing.T, found map[string]any) string {
	t.Helper()
	for _, entry := range found["externalRefs"].([]any) {
		current := entry.(map[string]any)
		if current["referenceType"] == "purl" {
			return current["referenceLocator"].(string)
		}
	}
	return ""
}

// TestSBOMStatesVendoredModules is the fix under test: a payload that carries packages of
// its own is described as carrying them, with the package URL a scanner follows.
func TestSBOMStatesVendoredModules(t *testing.T) {
	input := newVendoredFixture(t)
	document := documents(t, input)

	glob := packagesNamed(t, document, "glob")
	if len(glob) != 1 {
		t.Fatalf("document states %d glob packages, want 1", len(glob))
	}
	if got, want := glob[0]["versionInfo"], "10.5.0"; got != want {
		t.Errorf("glob version = %v, want %v", got, want)
	}
	if got, want := locatorOf(t, glob[0]), "pkg:npm/glob@10.5.0"; got != want {
		t.Errorf("glob purl = %q, want %q", got, want)
	}
	if checksums, present := glob[0]["checksums"]; present && checksums != nil {
		t.Errorf("a vendored module has no payload of its own, but it states %v", checksums)
	}
}

// TestSBOMKeepsBothClaimants records the decision that a vendored module and the payload
// carrying it both state the file: the deb really does contain those bytes and the module
// really is a package a scanner must see.
func TestSBOMKeepsBothClaimants(t *testing.T) {
	input := newVendoredFixture(t)
	document := documents(t, input)

	moduleFiles := filesOf(t, document, "glob")
	debFiles := filesOf(t, document, "nodejs")
	const manifest = "SPDXRef-File--usr-lib-node-modules-npm-node-modules-glob-package.json"
	if !moduleFiles[manifest] {
		t.Errorf("glob does not state %s; it states %v", manifest, keysOf(moduleFiles))
	}
	if !debFiles[manifest] {
		t.Errorf("nodejs gave up %s, but the deb still contains it", manifest)
	}
}

// TestSBOMStatesTheSameModuleTwiceWhenItsVersionsDiffer is the case a name-keyed scan gets
// wrong: two versions installed at two paths are two packages, not one.
func TestSBOMStatesTheSameModuleTwiceWhenItsVersionsDiffer(t *testing.T) {
	input := newVendoredFixture(t)
	document := documents(t, input)

	pacote := packagesNamed(t, document, "pacote")
	if len(pacote) != 2 {
		t.Fatalf("document states %d pacote packages, want 2", len(pacote))
	}
	versions := []string{pacote[0]["versionInfo"].(string), pacote[1]["versionInfo"].(string)}
	if versions[0] == versions[1] {
		t.Errorf("both pacote packages state version %q", versions[0])
	}
	for _, found := range pacote {
		locator := locatorOf(t, found)
		if !strings.HasSuffix(locator, "@"+found["versionInfo"].(string)) {
			t.Errorf("purl %q does not name version %v", locator, found["versionInfo"])
		}
	}
}

// TestSBOMIgnoresAProjectManifest refuses to invent a package for a manifest that states
// no version, which is an application's own build input.
func TestSBOMIgnoresAProjectManifest(t *testing.T) {
	input := newVendoredFixture(t)
	document := documents(t, input)

	if found := packagesNamed(t, document, "my-app"); len(found) != 0 {
		t.Errorf("document claims the project manifest as a package: %v", found)
	}
}

// TestSBOMVendoredModulesAreDeterministic pins that the same tree describes the same
// modules in the same order, which is what makes the document reproducible.
func TestSBOMVendoredModulesAreDeterministic(t *testing.T) {
	first := newVendoredFixture(t)
	second := newVendoredFixture(t)
	left, err := attest.SPDX(first)
	if err != nil {
		t.Fatal(err)
	}
	right, err := attest.SPDX(second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(left, right) {
		t.Error("two builds of the same tree produced different documents")
	}
}

// filesOf lists the files a package states it contains.
func filesOf(t *testing.T, document map[string]any, name string) map[string]bool {
	t.Helper()
	ids := map[string]bool{}
	for _, found := range packagesNamed(t, document, name) {
		ids[found["SPDXID"].(string)] = true
	}
	owned := map[string]bool{}
	for _, entry := range document["relationships"].([]any) {
		current := entry.(map[string]any)
		if !ids[current["spdxElementId"].(string)] {
			continue
		}
		if current["relationshipType"] != "CONTAINS" {
			continue
		}
		owned[current["relatedSpdxElement"].(string)] = true
	}
	return owned
}

func keysOf(found map[string]bool) []string {
	keys := make([]string, 0, len(found))
	for key := range found {
		keys = append(keys, key)
	}
	return keys
}

// TestSBOMReadsTheTopLevelNameOnly refuses a nested object's name. A package.json states
// the module's author as {"name": ...}, and reading that as the module's own name turns
// "glob" into a person's name.
func TestSBOMReadsTheTopLevelNameOnly(t *testing.T) {
	document := ecosystemFixture(t, "/usr/lib/node_modules/glob/package.json",
		[]byte(`{"name":"glob","version":"10.5.0","author":{"name":"isaacs","version":"x"}}`),
		"/usr/lib/node_modules/glob/index.js", []byte("glob"))
	stated := packagesNamed(t, document, "glob")
	if len(stated) != 1 {
		t.Fatalf("document states %d glob packages, want 1", len(stated))
	}
	if got, want := locatorOf(t, stated[0]), "pkg:npm/glob@10.5.0"; got != want {
		t.Errorf("purl = %q, want %q", got, want)
	}
}

// TestSBOMPythonFilesComeFromRECORD is the case a directory-based attribution gets wrong:
// two distributions installed into one site-packages directory each own only the files
// their own RECORD names, not every file beside them.
func TestSBOMPythonFilesComeFromRECORD(t *testing.T) {
	tree := vfs.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	const site = "/usr/lib/python3.13/site-packages"
	// pip ships a module and a console script; requests ships its own module.
	must(tree.File(site+"/pip-26.3.dist-info/METADATA",
		[]byte("Metadata-Version: 2.1\nName: pip\nVersion: 26.3\n"), vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/pip-26.3.dist-info/RECORD",
		[]byte("pip/__init__.py,sha256=x,10\npip/_internal/comma%2Cname.py,sha256=y,11\n"+
			"\"pip/_internal/quoted,name.py\",sha256=q,14\n"+
			"pip/_internal/literal%2Fname.py,sha256=w,9\n"+
			"../../../bin/pip,sha256=z,12\npip-26.3.dist-info/METADATA,,\n"),
		vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/pip/__init__.py", []byte("pip"), vfs.Attrs{Mode: 0o644}))
	// A file whose name really holds "%2C": pip records the name literally, so the
	// sequence is part of the name and must not be decoded into a comma.
	must(tree.File(site+"/pip/_internal/comma%2Cname.py", []byte("x"), vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/pip/_internal/comma,name.py", []byte("decoy"), vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/pip/_internal/quoted,name.py", []byte("q"), vfs.Attrs{Mode: 0o644}))
	// A file whose name really holds "%2F": the sequence stays literal and must not
	// turn into a separator.
	must(tree.File(site+"/pip/_internal/literal%2Fname.py", []byte("w"), vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/pip/_internal/literal/name.py", []byte("decoy"), vfs.Attrs{Mode: 0o644}))
	must(tree.File("/usr/bin/pip", []byte("#!/usr/bin/python3"), vfs.Attrs{Mode: 0o755}))
	must(tree.File(site+"/requests-2.32.3.dist-info/METADATA",
		[]byte("Metadata-Version: 2.1\nName: requests\nVersion: 2.32.3\n"),
		vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/requests-2.32.3.dist-info/RECORD",
		[]byte("requests/__init__.py,sha256=r,13\n"), vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/requests/__init__.py", []byte("requests"), vfs.Attrs{Mode: 0o644}))
	// A file no distribution's RECORD names belongs to neither of them.
	must(tree.File(site+"/leftover.py", []byte("stray"), vfs.Attrs{Mode: 0o644}))

	document := documents(t, &attest.SBOMInput{
		Name: "python-image", Platform: "linux/amd64",
		Subject: "sha256:" + strings.Repeat("12", 32), Tree: tree,
	})

	pip := filesOf(t, document, "pip")
	for _, want := range []string{
		"SPDXRef-File--usr-lib-python3.13-site-packages-pip---init--.py",
		"SPDXRef-File--usr-lib-python3.13-site-packages-pip--internal-comma-2Cname.py",
		"SPDXRef-File--usr-lib-python3.13-site-packages-pip--internal-quoted-name.py",
		"SPDXRef-File--usr-lib-python3.13-site-packages-pip--internal-literal-2Fname.py",
		"SPDXRef-File--usr-bin-pip",
	} {
		if !pip[want] {
			t.Errorf("pip does not state %s; it states %v", want, keysOf(pip))
		}
	}
	// The "%2F" in the recorded name is literal, so it must not be read as the
	// separator of a different file.
	if pip["SPDXRef-File--usr-lib-python3.13-site-packages-pip--internal-literal-name.py"] {
		t.Errorf("pip claims the file a decoded %%2F separator would name")
	}
	// The "%2C" in the recorded name is literal, so it must not be read as a
	// comma naming a different file.
	if pip["SPDXRef-File--usr-lib-python3.13-site-packages-pip--internal-comma-name.py"] {
		t.Errorf("pip claims the file a decoded %%2C comma would name")
	}
	const requestsFile = "SPDXRef-File--usr-lib-python3.13-site-packages-requests---init--.py"
	if pip[requestsFile] {
		t.Errorf("pip claims a file requests' RECORD installs")
	}
	for _, stray := range []string{requestsFile,
		"SPDXRef-File--usr-lib-python3.13-site-packages-leftover.py"} {
		if pip[stray] {
			t.Errorf("pip claims %s, which its RECORD does not name", stray)
		}
	}
	if requests := filesOf(t, document, "requests"); !requests[requestsFile] {
		t.Errorf("requests does not state its own module; it states %v", keysOf(requests))
	}
}

// TestSBOMMalformedRecordIsReported is the other half of RECORD ownership: a row the CSV
// reader rejects must surface as an error, not silently end the parse and leave the
// distribution owning only the rows read before it.
func TestSBOMMalformedRecordIsReported(t *testing.T) {
	tree := vfs.New()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	const site = "/usr/lib/python3.13/site-packages"
	must(tree.File(site+"/pip-26.3.dist-info/METADATA",
		[]byte("Metadata-Version: 2.1\nName: pip\nVersion: 26.3\n"), vfs.Attrs{Mode: 0o644}))
	// The first row is fine; the second holds a bare quote in an unquoted field, which
	// the CSV reader rejects.
	must(tree.File(site+"/pip-26.3.dist-info/RECORD",
		[]byte("pip/__init__.py,sha256=x,10\npip/bad\"quote.py,sha256=y,11\n"),
		vfs.Attrs{Mode: 0o644}))
	must(tree.File(site+"/pip/__init__.py", []byte("pip"), vfs.Attrs{Mode: 0o644}))

	_, err := attest.SPDX(&attest.SBOMInput{
		Name: "python-image", Platform: "linux/amd64",
		Subject: "sha256:" + strings.Repeat("12", 32), Tree: tree,
	})
	if err == nil {
		t.Fatal("a malformed RECORD row was accepted; the parse must be reported, not truncated")
	}
	if !strings.Contains(err.Error(), "RECORD") || !strings.Contains(err.Error(), "malformed") {
		t.Errorf("error does not name the malformed RECORD: %v", err)
	}
}

// TestSBOMPresentButUnusableRecordIsReported covers the RECORD routes that must not take
// the missing-file fallback: a RECORD that is present but not a regular file or larger
// than a manifest, and rows whose width or path is malformed. Each must surface as an
// error naming the RECORD, because an incomplete ownership list emitted as valid is
// worse than no list at all.
func TestSBOMPresentButUnusableRecordIsReported(t *testing.T) {
	const site = "/usr/lib/python3.13/site-packages"
	const record = site + "/pip-26.3.dist-info/RECORD"
	metadata := []byte("Metadata-Version: 2.1\nName: pip\nVersion: 26.3\n")
	cases := []struct {
		name    string
		record  func(t *testing.T, tree *vfs.Tree)
		wantErr string
	}{
		{
			name: "symlink instead of a file",
			record: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.Symlink(record, "METADATA", vfs.Attrs{Mode: 0o777}); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "not a regular file",
		},
		{
			name: "directory instead of a file",
			record: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.Dir(record, vfs.Attrs{Mode: 0o755}); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "not a regular file",
		},
		{
			// The smallest content that crosses the manifest bound, so the test
			// allocates only what the bound itself requires.
			name: "larger than a manifest",
			record: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.File(record, make([]byte, 1<<20+1), vfs.Attrs{Mode: 0o644}); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "larger than a manifest",
		},
		{
			name: "row with too few fields",
			record: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.File(record, []byte("pip/__init__.py,sha256=x\n"), vfs.Attrs{Mode: 0o644}); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "malformed",
		},
		{
			name: "row with no path",
			record: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.File(record, []byte(",,\n"), vfs.Attrs{Mode: 0o644}); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "malformed",
		},
		{
			// A row may leave the hash and size empty, as a distribution's own
			// RECORD entry does; only the path must be present.
			name: "empty hash and size are fine",
			record: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.File(record,
					[]byte("pip/__init__.py,sha256=x,10\npip-26.3.dist-info/RECORD,,\n"),
					vfs.Attrs{Mode: 0o644}); err != nil {
					t.Fatal(err)
				}
			},
			wantErr: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			must := func(err error) {
				if err != nil {
					t.Fatal(err)
				}
			}
			must(tree.File(site+"/pip-26.3.dist-info/METADATA", metadata, vfs.Attrs{Mode: 0o644}))
			must(tree.File(site+"/pip/__init__.py", []byte("pip"), vfs.Attrs{Mode: 0o644}))
			tc.record(t, tree)

			_, err := attest.SPDX(&attest.SBOMInput{
				Name: "python-image", Platform: "linux/amd64",
				Subject: "sha256:" + strings.Repeat("12", 32), Tree: tree,
			})
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("a usable RECORD was rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("an unusable RECORD was silently accepted; want an error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), "RECORD") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error does not name the unusable RECORD (%q): %v", tc.wantErr, err)
			}
		})
	}
}
