package verify

import (
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/distro/deb"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

func testSelection(kind, name, source string, size int64) packageSelection {
	return packageSelection{kind: kind, identity: packageIdentity{
		repository: "mirror", name: name, version: "1.0", architecture: "amd64", source: source,
		content: lock.Content{Path: "pool/main/" + name + "_1.0_amd64.deb", SHA256: strings.Repeat("a", 64), Size: size},
	}}
}

func indexedPackage(name string, size int64) deb.Package {
	return deb.Package{
		Name: name, Version: "1.0", Architecture: "amd64",
		Filename: "pool/main/" + name + "_1.0_amd64.deb", SHA256: strings.Repeat("a", 64), Size: size,
	}
}

// Replay must retain only the identities the lock asked about. Recording every
// payload the index offered makes memory follow the index rather than the selection,
// and an index is exactly the part of a build an attacker controls.
func TestReplayRetainsOnlyRequestedIdentities(t *testing.T) {
	items := []packageSelection{testSelection("package", "demo", "", 42)}
	tracked := newSelections(items)
	stanzas := make([]deb.Package, 0, 1002)
	stanzas = append(stanzas, indexedPackage("demo", 42))
	for i := range 1000 {
		stanzas = append(stanzas, indexedPackage("other", int64(i+1)))
	}
	// Duplicates are matched as they are decoded, not buffered per occurrence.
	stanzas = append(stanzas, indexedPackage("demo", 42))
	for i := range stanzas {
		tracked.matchStanza("mirror", &stanzas[i])
	}
	if len(tracked.indexed) != 1 {
		t.Fatalf("retained %d indexed payloads, want 1", len(tracked.indexed))
	}
	if err := tracked.check(items); err != nil {
		t.Fatalf("requested payload reported missing: %v", err)
	}
}

// The source mismatch is told apart from a miss by the payload alone, so the match
// has to keep a payload whose source differs.
func TestReplayKeepsPayloadForSourceMismatch(t *testing.T) {
	items := []packageSelection{testSelection("package", "demo", "demo-src", 42)}
	tracked := newSelections(items)
	stanzas := []deb.Package{
		indexedPackage("demo", 42),
		indexedPackage("other", 7),
	}
	for i := range stanzas {
		tracked.matchStanza("mirror", &stanzas[i])
	}
	if len(tracked.indexed) != 1 {
		t.Fatalf("retained %d indexed payloads, want 1", len(tracked.indexed))
	}
	err := tracked.check(items)
	if err == nil || !strings.Contains(err.Error(), `source "demo-src" does not match`) {
		t.Fatalf("error = %v, want the source mismatch", err)
	}
}
