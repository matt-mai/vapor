package deb

import (
	"strings"
	"testing"
)

func stanzaIndex(count int) []byte {
	var data strings.Builder
	for range count {
		data.WriteString("Package: pkg\nVersion: 1.0\nArchitecture: all\n")
		data.WriteString("Filename: pool/main/p/pkg/pkg_1.0_all.deb\nSize: 1\nSHA256: ")
		data.WriteString(strings.Repeat("a", 64))
		data.WriteString("\n\n")
	}
	return []byte(data.String())
}

// An index may not turn its bounded bytes into an unbounded number of records: the
// decoded stanzas are capped while decoding, not after the whole index was retained.
func TestParsePackagesStanzaBound(t *testing.T) {
	index := Index{Component: "main", Architecture: "amd64"}
	visitNone := func(Package) error { return nil }
	if err := scanPackages(stanzaIndex(3), &index, "resolute", 2, visitNone); err == nil ||
		!strings.Contains(err.Error(), "exceeds 2 stanzas") {
		t.Fatalf("stanza bound error = %v", err)
	}
	var packages []Package
	err := scanPackages(stanzaIndex(2), &index, "resolute", 2, func(pkg Package) error {
		packages = append(packages, pkg)
		return nil
	})
	if err != nil || len(packages) != 2 {
		t.Fatalf("packages = %d, error = %v", len(packages), err)
	}
	// The bound counts decoded stanzas, not visited records, so a visitor that
	// retains nothing cannot turn a bounded index into an unbounded decode.
	if err := scanPackages(stanzaIndex(3), &index, "resolute", 2, visitNone); err == nil ||
		!strings.Contains(err.Error(), "exceeds 2 stanzas") {
		t.Fatalf("unretained stanza bound error = %v", err)
	}
}

// A stanza reaches the caller as soon as it ends, so an index is never held as a second
// copy of every stanza before decoding starts.
func TestScanPackageStanzasEmitsAsItGoes(t *testing.T) {
	var names []string
	err := scanPackageStanzas(stanzaIndex(3), func(fields map[string]string) error {
		names = append(names, fields["package"])
		return nil
	})
	if err != nil || len(names) != 3 {
		t.Fatalf("emitted %d stanzas, error = %v", len(names), err)
	}

	// A malformed record ends the decode, so the records after it are never emitted.
	duplicate := []byte("Package: dup\nPackage: dup\n\n")
	stanzaCount := 0
	err = scanPackageStanzas(append(stanzaIndex(2), duplicate...), func(map[string]string) error {
		stanzaCount++
		return nil
	})
	if err == nil || stanzaCount != 2 {
		t.Fatalf("emitted %d stanzas before the malformed one, error = %v", stanzaCount, err)
	}
}
