package builder

import (
	"archive/tar"
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/vfs"
)

// The import limits bound one archive. An image assembled from many archives needs
// a bound of its own, or its peak memory is the sum of everything it admitted.
func TestBudget_BoundsTheImageNotTheArchive(t *testing.T) {
	// The budget is scaled down rather than filled to the real bound: charging a
	// tree of a million entries would make this test a memory benchmark.
	budgeted := &extractionBudget{entries: 8, bytes: imageBudget().bytes}
	half := vfs.New()
	for index := range 5 {
		if err := half.File(fmt.Sprintf("/f%d", index), nil, vfs.Attrs{Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
	}
	if err := budgeted.charge(half); err != nil {
		t.Fatalf("first half: %v", err)
	}
	if err := budgeted.charge(half); err == nil ||
		!strings.Contains(err.Error(), "image content exceeds") {
		t.Fatalf("second half error = %v, want the image bound enforced", err)
	}
}

// An import is bounded by what the image has left, not only by the per-archive
// default, so a later package cannot admit a full archive's worth and be refused
// only after it is already in memory.
func TestBudget_NarrowsTheImportBound(t *testing.T) {
	budgeted := &extractionBudget{entries: 4, bytes: 16}
	spent := vfs.New()
	for _, p := range []string{"/a", "/b"} {
		if err := spent.File(p, nil, vfs.Attrs{Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
	}
	if err := budgeted.charge(spent); err != nil {
		t.Fatalf("first package: %v", err)
	}
	limits, err := budgeted.limits()
	if err != nil {
		t.Fatalf("limits: %v", err)
	}
	if limits.MaxEntries != 2 || limits.MaxTotalSize != 16 {
		t.Fatalf("limits = %+v, want the remaining budget", limits)
	}
	// Three entries fit one archive's default bound but not what is left of the
	// image, so the later import fails as soon as it passes the remaining bound.
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, name := range []string{"./x", "./y", "./z"} {
		if err := writer.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644}); err != nil {
			t.Fatalf("write header: %v", err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if _, err := vfs.ImportTar(bytes.NewReader(buffer.Bytes()), vfs.Origin{Package: "late"}, limits); err == nil ||
		!strings.Contains(err.Error(), "exceeds 2 entries") {
		t.Fatalf("error = %v, want the remaining entry bound enforced", err)
	}
}

// An exhausted budget is not rounded up to one: the next payload is refused
// before it is extracted, because the import limits must be positive and a zero
// allowance cannot be expressed as one.
func TestBudget_ExhaustedBudgetRefusesTheNextPayload(t *testing.T) {
	spent := vfs.New()
	for _, p := range []string{"/a", "/b"} {
		if err := spent.File(p, nil, vfs.Attrs{Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
	}
	budgeted := &extractionBudget{entries: 2, bytes: 8}
	if err := budgeted.charge(spent); err != nil {
		t.Fatalf("charge: %v", err)
	}
	if _, err := budgeted.limits(); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("entries exhausted: error = %v, want a refusal", err)
	}
	budgeted = &extractionBudget{entries: 4, bytes: 8}
	full := vfs.New()
	if err := full.File("/c", make([]byte, 8), vfs.Attrs{Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := budgeted.charge(full); err != nil {
		t.Fatalf("charge to exactly the bound: %v", err)
	}
	if _, err := budgeted.limits(); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("bytes exhausted: error = %v, want a refusal", err)
	}
}

// Content bytes are bounded the same way, so many small packages that each fit
// cannot add up to an image that does not.
func TestBudget_BoundsBytes(t *testing.T) {
	budget := imageBudget()
	budgeted := &extractionBudget{entries: budget.entries, bytes: 16}
	large := vfs.New()
	if err := large.File("/a", make([]byte, 9), vfs.Attrs{Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if err := budgeted.charge(large); err != nil {
		t.Fatalf("first package: %v", err)
	}
	if err := budgeted.charge(large); err == nil ||
		!strings.Contains(err.Error(), "image content exceeds") {
		t.Fatalf("second package error = %v, want the image bound enforced", err)
	}
}
