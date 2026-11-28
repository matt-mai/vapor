package closure_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/closure"
	"github.com/matt-mai/vapor/internal/vfs"
)

const (
	machineAMD64 = 62
	machineARM64 = 183

	sectionNull    = 0
	sectionDynamic = 6
	sectionStrtab  = 3

	progLoad    = 1
	progDynamic = 2
	progInterp  = 3

	dynNeeded  = 1
	dynStrtab  = 5
	dynStrsz   = 10
	dynRpath   = 15
	dynRunpath = 29
	dynFlags1  = 0x6ffffffb
	dynNull    = 0

	shfCompressed = 0x800
)

var origin = vfs.Origin{Package: "pkg", Slice: "pkg_slice", Path: "slices/pkg.yaml"}

// elfSpec describes the minimal object the tests need: an interpreter, the
// dependencies it names and the search paths it declares.
type elfSpec struct {
	interpreter string
	needed      []string
	rpath       string
	runpath     string
	machine     uint16
	pie         bool
}

func build(t *testing.T, spec elfSpec) []byte {
	t.Helper()
	if spec.machine == 0 {
		spec.machine = machineAMD64
	}

	strtab := []byte{0}
	str := func(s string) uint32 {
		if s == "" {
			return 0
		}
		off := uint32(len(strtab))
		strtab = append(strtab, s...)
		strtab = append(strtab, 0)
		return off
	}

	var dynamic []byte
	entry := func(tag uint64, value uint64) {
		dynamic = binary.LittleEndian.AppendUint64(dynamic, tag)
		dynamic = binary.LittleEndian.AppendUint64(dynamic, value)
	}
	for _, name := range spec.needed {
		entry(dynNeeded, uint64(str(name)))
	}
	if spec.rpath != "" {
		entry(dynRpath, uint64(str(spec.rpath)))
	}
	if spec.runpath != "" {
		entry(dynRunpath, uint64(str(spec.runpath)))
	}
	if spec.pie {
		entry(dynFlags1, 0x08000000)
	}
	entry(dynNull, 0)

	interp := append([]byte(spec.interpreter), 0)

	shstrtab := []byte{0}
	shstr := func(s string) uint32 {
		off := uint32(len(shstrtab))
		shstrtab = append(shstrtab, s...)
		shstrtab = append(shstrtab, 0)
		return off
	}
	nameDynamic := shstr(".dynamic")
	nameDynstr := shstr(".dynstr")
	nameShstrtab := shstr(".shstrtab")

	phnum := 2
	if spec.interpreter != "" {
		phnum++
	}
	const ehsize, phentsize, shentsize = 64, 56, 64
	phoff := uint64(ehsize)
	interpOff := phoff + uint64(phnum*phentsize)
	dynamicOff := interpOff + uint64(len(interp))
	dynstrOff := dynamicOff + uint64(len(dynamic))
	shstrtabOff := dynstrOff + uint64(len(strtab))
	shoff := shstrtabOff + uint64(len(shstrtab))

	out := make([]byte, shoff+4*shentsize)
	out[0], out[1], out[2], out[3] = 0x7f, 'E', 'L', 'F'
	out[4], out[5], out[6] = 2, 1, 1

	le := binary.LittleEndian
	le.PutUint16(out[16:], 3) // ET_DYN
	le.PutUint16(out[18:], spec.machine)
	le.PutUint32(out[20:], 1) // EV_CURRENT
	le.PutUint64(out[32:], phoff)
	le.PutUint64(out[40:], shoff)
	le.PutUint16(out[52:], ehsize)
	le.PutUint16(out[54:], phentsize)
	le.PutUint16(out[56:], uint16(phnum))
	le.PutUint16(out[58:], shentsize)
	le.PutUint16(out[60:], 4)
	le.PutUint16(out[62:], 3) // .shstrtab

	phdr := func(index int, typ uint32, off uint64, size uint64) {
		base := ehsize + index*phentsize
		le.PutUint32(out[base:], typ)
		le.PutUint32(out[base+4:], 4) // PF_R
		le.PutUint64(out[base+8:], off)
		le.PutUint64(out[base+32:], size)
		le.PutUint64(out[base+40:], size)
	}
	phdr(0, progLoad, 0, uint64(len(out)))
	next := 1
	if spec.interpreter != "" {
		phdr(next, progInterp, interpOff, uint64(len(interp)))
		next++
	}
	phdr(next, progDynamic, dynamicOff, uint64(len(dynamic)))

	copy(out[interpOff:], interp)
	copy(out[dynamicOff:], dynamic)
	copy(out[dynstrOff:], strtab)
	copy(out[shstrtabOff:], shstrtab)

	shdr := func(index int, name uint32, typ uint32, off uint64, size uint64, link uint32) {
		base := shoff + uint64(index*shentsize)
		le.PutUint32(out[base:], name)
		le.PutUint32(out[base+4:], typ)
		le.PutUint64(out[base+24:], off)
		le.PutUint64(out[base+32:], size)
		le.PutUint32(out[base+40:], link)
		le.PutUint64(out[base+48:], 1)
	}
	shdr(1, nameDynamic, sectionDynamic, dynamicOff, uint64(len(dynamic)), 2)
	shdr(2, nameDynstr, sectionStrtab, dynstrOff, uint64(len(strtab)), 0)
	shdr(3, nameShstrtab, sectionStrtab, shstrtabOff, uint64(len(shstrtab)), 0)
	return out
}

// staticELF is a 32-bit header-only object, used for the wrong-class case.
func staticELF(t *testing.T) []byte {
	t.Helper()
	out := make([]byte, 52)
	out[0], out[1], out[2], out[3] = 0x7f, 'E', 'L', 'F'
	out[4], out[5], out[6] = 1, 1, 1
	le := binary.LittleEndian
	le.PutUint16(out[16:], 2) // ET_EXEC
	le.PutUint16(out[18:], 3) // EM_386
	le.PutUint32(out[20:], 1)
	le.PutUint16(out[40:], 52)
	le.PutUint16(out[42:], 32)
	return out
}

func add(t *testing.T, tree *vfs.Tree, p string, data []byte) {
	t.Helper()
	if err := tree.File(p, data, vfs.Attrs{Mode: 0o755, Origin: origin}); err != nil {
		t.Fatalf("File %s: %v", p, err)
	}
}

// addLibrary writes an object with no execute bit, which is how a distribution ships a
// shared library. The loader still maps it, but only through a chain that reaches it.
func addLibrary(t *testing.T, tree *vfs.Tree, p string, data []byte) {
	t.Helper()
	if err := tree.File(p, data, vfs.Attrs{Mode: 0o644, Origin: origin}); err != nil {
		t.Fatalf("File %s: %v", p, err)
	}
}

func addLink(t *testing.T, tree *vfs.Tree, p, target string) {
	t.Helper()
	if err := tree.Symlink(p, target, vfs.Attrs{Origin: origin}); err != nil {
		t.Fatalf("Symlink %s: %v", p, err)
	}
}

// completeTree holds an object whose interpreter and library both exist.
func completeTree(t *testing.T) *vfs.Tree {
	t.Helper()
	tree := vfs.New()
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", build(t, elfSpec{}))
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libm.so.6", build(t, elfSpec{}))
	add(t, tree, "/usr/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	addLink(t, tree, "/lib64", "usr/lib64")
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libc.so.6"},
	}))
	return tree
}

func TestCheck_CompleteTree(t *testing.T) {
	if err := closure.Check(completeTree(t), "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheck_StaticObjectNeedsNothing(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/bin/static", staticObject(t))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

// staticObject is a 64-bit amd64 object with no interpreter and no dynamic
// segment.
func staticObject(t *testing.T) []byte {
	t.Helper()
	out := make([]byte, 64)
	out[0], out[1], out[2], out[3] = 0x7f, 'E', 'L', 'F'
	out[4], out[5], out[6] = 2, 1, 1
	le := binary.LittleEndian
	le.PutUint16(out[16:], 2)
	le.PutUint16(out[18:], machineAMD64)
	le.PutUint32(out[20:], 1)
	le.PutUint16(out[52:], 64)
	le.PutUint16(out[54:], 56)
	return out
}

func TestCheck_ReportsMissingInterpreterAndLibrary(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libc.so.6", "libz.so.1"},
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil {
		t.Fatal("expected failures")
	}
	for _, want := range []string{
		"/usr/bin/app: interpreter /lib64/ld-linux-x86-64.so.2 is missing",
		"/usr/bin/app: needs libc.so.6, which is not in the image",
		"/usr/bin/app: needs libz.so.1, which is not in the image",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want %q", err, want)
		}
	}
}

func TestCheck_LibraryThroughSymlinkChain(t *testing.T) {
	tree := completeTree(t)
	addLink(t, tree, "/usr/lib/x86_64-linux-gnu/libm.so", "libm.so.6")
	add(t, tree, "/usr/bin/user", build(t, elfSpec{needed: []string{"libm.so"}}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheck_DanglingLibrarySymlinkIsMissing(t *testing.T) {
	tree := completeTree(t)
	addLink(t, tree, "/usr/lib/x86_64-linux-gnu/libgone.so", "libgone.so.1")
	add(t, tree, "/usr/bin/user", build(t, elfSpec{needed: []string{"libgone.so"}}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "needs libgone.so") {
		t.Fatalf("error = %v", err)
	}
}

// The loader gives up with ELOOP after 40 followed symlinks, so a dependency
// reachable only through a longer chain is not in the image as far as it is
// concerned — for a name-only lookup and for a name that is itself a path.
func TestCheck_LibraryBeyondTheSymlinkHopLimitIsMissing(t *testing.T) {
	chain := func(t *testing.T, tree *vfs.Tree, dir string, links int) {
		t.Helper()
		addLibrary(t, tree, dir+"/libx.so.1", build(t, elfSpec{}))
		addLink(t, tree, dir+"/l1", "libx.so.1")
		for i := 2; i <= links; i++ {
			addLink(t, tree, fmt.Sprintf("%s/l%d", dir, i), fmt.Sprintf("l%d", i-1))
		}
	}
	tree := vfs.New()
	chain(t, tree, "/opt/lib", 40)
	add(t, tree, "/usr/bin/user", build(t, elfSpec{
		needed:  []string{"l40"},
		runpath: "/opt/lib",
	}))
	add(t, tree, "/usr/bin/pathed", build(t, elfSpec{
		needed: []string{"/opt/lib/l40"},
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check with 40-link chains: %v", err)
	}

	tree = vfs.New()
	chain(t, tree, "/opt/lib", 41)
	add(t, tree, "/usr/bin/user", build(t, elfSpec{
		needed:  []string{"l41"},
		runpath: "/opt/lib",
	}))
	add(t, tree, "/usr/bin/pathed", build(t, elfSpec{
		needed: []string{"/opt/lib/l41"},
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil {
		t.Fatal("expected failures for the 41-link chains")
	}
	for _, want := range []string{
		"/usr/bin/user: needs l41, which is not in the image",
		"/usr/bin/pathed: needs /opt/lib/l41, which is not in the image",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want %q", err, want)
		}
	}
}

func TestCheck_RunpathAndRpath(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/opt/app/lib/libcustom.so.1", build(t, elfSpec{}))
	add(t, tree, "/opt/app/lib/libother.so.2", build(t, elfSpec{}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		needed:  []string{"libcustom.so.1"},
		runpath: "$ORIGIN/../lib",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}

	// DT_RPATH is ignored once DT_RUNPATH is present, as glibc does.
	add(t, tree, "/opt/app/bin/other", build(t, elfSpec{
		needed:  []string{"libother.so.2"},
		rpath:   "/opt/app/lib",
		runpath: "/nowhere",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "needs libother.so.2") {
		t.Fatalf("error = %v", err)
	}
}

// glibc uses a loader's DT_RPATH for everything it pulls in, so a library may find
// its own dependency through the executable's RPATH.
func TestCheck_InheritsRpathFromTheLoader(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/liby.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/libx.so.1", build(t, elfSpec{needed: []string{"liby.so.2"}}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/custom",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

// DT_RUNPATH applies only to the object that carries it, so it is not inherited.
func TestCheck_DoesNotInheritRunpath(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/liby.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/libx.so.1", build(t, elfSpec{needed: []string{"liby.so.2"}}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		runpath:     "/custom",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/custom/libx.so.1: needs liby.so.2") {
		t.Fatalf("error = %v", err)
	}
}

// glibc checks whether DT_RUNPATH is present, not whether it holds a usable
// directory, so a RUNPATH of ":" disables RPATH instead of falling back to it.
func TestCheck_EmptyRunpathDisablesRpath(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/opt/app/lib/libx.so.1", build(t, elfSpec{}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		needed:  []string{"libx.so.1"},
		rpath:   "/opt/app/lib",
		runpath: ":",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "needs libx.so.1") {
		t.Fatalf("error = %v", err)
	}
}

// A search directory is resolved with filesystem semantics, not lexically: ".."
// after a symlinked component reaches the directory the link names.
func TestCheck_ResolvesSearchDirectoriesThroughSymlinks(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/real/deep/libx.so.1", build(t, elfSpec{}))
	addLink(t, tree, "/opt/link", "/real/deep")
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		needed:  []string{"libx.so.1"},
		runpath: "/opt/link/../deep",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}

	// The lexically cleaned form "/opt/deep" does not exist, so a checker that
	// cleaned first would report the library missing.
	add(t, tree, "/opt/app/bin/other", build(t, elfSpec{
		needed:  []string{"libx.so.1"},
		runpath: "/opt/link/../lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/opt/app/bin/other: needs libx.so.1") {
		t.Fatalf("error = %v", err)
	}
}

// The loader walks every component of a search directory and fails with ENOENT on
// the first missing one, so a later ".." cannot erase it: "/opt/gone/../lib" finds
// nothing even though /opt/lib exists.
func TestCheck_DotDotAfterAMissingComponentFindsNothing(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/opt/lib/libx.so.1", build(t, elfSpec{}))
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		needed:  []string{"libx.so.1"},
		runpath: "/opt/gone/../lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/usr/bin/app: needs libx.so.1") {
		t.Fatalf("error = %v, want the dependency reported missing", err)
	}

	// The same rule applies to a dependency name that is itself a path.
	add(t, tree, "/usr/bin/other", build(t, elfSpec{needed: []string{"/opt/gone/../lib/libx.so.1"}}))
	err = closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/usr/bin/other: needs /opt/gone/../lib/libx.so.1") {
		t.Fatalf("error = %v, want the path dependency reported missing", err)
	}
}

func TestCheck_SkipsUnresolvedDollarDirectories(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", build(t, elfSpec{}))
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		needed:  []string{"libc.so.6"},
		runpath: "/usr/lib/$LIB",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheck_NeededWithSlashIsAPath(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/opt/lib/libdirect.so.1", build(t, elfSpec{}))
	add(t, tree, "/usr/bin/app", build(t, elfSpec{needed: []string{"/opt/lib/libdirect.so.1"}}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
	add(t, tree, "/usr/bin/bad", build(t, elfSpec{needed: []string{"/opt/lib/libabsent.so.1"}}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/opt/lib/libabsent.so.1") {
		t.Fatalf("error = %v", err)
	}
}

func TestCheck_ReportsWrongClassMachineAndContent(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"wrong class", staticELF(t), "is ELF class ELFCLASS32"},
		{"wrong machine", build(t, elfSpec{machine: machineARM64}), "is machine EM_AARCH64"},
		{"unparsable", []byte("\x7fELF\x02\x01\x01\x00garbage"), "unparsable ELF content"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", tc.data)
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestCheck_ReportsDynamicSegmentWithoutSection(t *testing.T) {
	data := build(t, elfSpec{needed: []string{"libc.so.6"}})
	// Retag the .dynamic section as SHT_NULL, leaving PT_DYNAMIC in place.
	shoff := binary.LittleEndian.Uint64(data[40:])
	binary.LittleEndian.PutUint32(data[shoff+64+4:], sectionNull)
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", data)
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "no dynamic section") {
		t.Fatalf("error = %v", err)
	}
}

// The loader runs the PT_DYNAMIC segment and resolves names through the
// DT_STRTAB it points at, while the check reads the SHT_DYNAMIC section and the
// string table that section's header links to. When the two disagree, certifying
// the section's entries can leave a runtime dependency unchecked, so the object
// is refused instead of certified.
func TestCheck_RejectsDynamicMetadataThatDoesNotDescribeTheRuntime(t *testing.T) {
	// The test objects map the whole file at virtual address 0, so a virtual
	// address is the file offset of the byte it names.
	strtabSize := func(out []byte) uint64 {
		return binary.LittleEndian.Uint64(out[shoffOf(out)+2*64+32:])
	}
	// runtimeStrtab rewrites the last two entries of the dynamic section of an
	// object built with a needed name and a runpath — DT_NEEDED, DT_RUNPATH,
	// DT_NULL — into DT_STRSZ and DT_STRTAB naming the given table offset and
	// size.
	runtimeStrtab := func(out []byte, strtabOff, strsz uint64) {
		dynamicOff := sectionOffset(out, 1)
		binary.LittleEndian.PutUint64(out[dynamicOff+16:], dynStrsz)
		binary.LittleEndian.PutUint64(out[dynamicOff+24:], strsz)
		binary.LittleEndian.PutUint64(out[dynamicOff+32:], dynStrtab)
		binary.LittleEndian.PutUint64(out[dynamicOff+40:], strtabOff)
	}
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
		want   string
	}{
		{
			name: "dynamic section at another offset than the segment",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				// Point the .dynamic section header at the .dynstr data, leaving
				// PT_DYNAMIC where it is.
				binary.LittleEndian.PutUint64(out[shoffOf(out)+1*64+24:], sectionOffset(out, 2))
				return out
			},
			want: "does not describe the PT_DYNAMIC segment",
		},
		{
			name: "dynamic section ends before the segment does",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				// Shrink .dynamic by one entry, so the segment holds an entry the
				// section never reads.
				size := binary.LittleEndian.Uint64(out[shoffOf(out)+1*64+32:])
				binary.LittleEndian.PutUint64(out[shoffOf(out)+1*64+32:], size-16)
				return out
			},
			want: "does not describe the PT_DYNAMIC segment",
		},
		{
			name: "linked string table is not the runtime one",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}, runpath: "/opt/lib"})
				// The section still links to .dynstr, but the runtime segment
				// names .shstrtab as its string table.
				runtimeStrtab(out, sectionOffset(out, 3), strtabSize(out))
				return out
			},
			want: "does not describe the runtime dynamic string table",
		},
		{
			name: "linked string table begins before the runtime one",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}, runpath: "/opt/lib"})
				// The runtime segment names a table inside .dynstr, past its
				// first bytes, sized so the linked section still covers it. A
				// string offset is resolved against the base of the table read,
				// so the same DT_NEEDED offset names different bytes in the
				// section the check reads and the table the loader resolves.
				runtimeStrtab(out, sectionOffset(out, 2)+5, 4)
				return out
			},
			want: "does not describe the runtime dynamic string table",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", tc.object(t))
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}

	// The same shape whose section and linked string table do describe the
	// runtime segment and string table is not refused for this reason; it still
	// fails on the library it names.
	out := build(t, elfSpec{needed: []string{"libc.so.6"}, runpath: "/opt/lib"})
	runtimeStrtab(out, sectionOffset(out, 2), strtabSize(out))
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", out)
	err := closure.Check(tree, "linux/amd64")
	if err != nil && strings.Contains(err.Error(), "does not describe") {
		t.Fatalf("error = %v, want no correspondence refusal", err)
	}
}

// The loader runs the dynamic entries up to the first DT_NULL and no further,
// so a DT_NEEDED the section holds past that entry is not a dependency the
// loader resolves. The check reads the same entries: the object below names
// libmissing.so only past its DT_NULL, and the check must not demand it.
func TestCheck_IgnoresDynamicEntriesPastDTNull(t *testing.T) {
	out := build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libc.so.6", "libmissing.so"},
	})
	// Turn the first DT_NEEDED into DT_NULL, leaving the DT_NEEDED for
	// libmissing.so past the entry the loader stops at.
	binary.LittleEndian.PutUint64(out[sectionOffset(out, 1):], dynNull)
	tree := vfs.New()
	add(t, tree, "/usr/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	addLink(t, tree, "/lib64", "usr/lib64")
	add(t, tree, "/usr/bin/app", out)
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

func TestCheck_DoesNotCopyHardlinkedELFBodies(t *testing.T) {
	const binarySize = 512 << 10
	tree := vfs.New()
	body := make([]byte, binarySize)
	copy(body, build(t, elfSpec{}))
	add(t, tree, "/bin/primary", body)
	for i := range 16 {
		if err := tree.Hardlink("/bin/link"+strconv.Itoa(i), "/bin/primary", origin); err != nil {
			t.Fatal(err)
		}
	}
	var checkErr error
	result := testing.Benchmark(func(b *testing.B) {
		for b.Loop() {
			checkErr = closure.Check(tree, "linux/amd64")
		}
	})
	if checkErr != nil {
		t.Fatal(checkErr)
	}
	if got := result.AllocedBytesPerOp(); got >= binarySize {
		t.Fatalf("closure allocated %d bytes per check, want less than one binary body (%d bytes)", got, binarySize)
	}
}

func TestCheck_IgnoresNonELFAndArm64Tree(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/share/doc/readme", []byte("not an object"))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}

	tree = vfs.New()
	add(t, tree, "/usr/lib/aarch64-linux-gnu/libc.so.6", build(t, elfSpec{machine: machineARM64}))
	add(t, tree, "/usr/bin/app", build(t, elfSpec{machine: machineARM64, needed: []string{"libc.so.6"}}))
	if err := closure.Check(tree, "linux/arm64"); err != nil {
		t.Fatalf("Check arm64: %v", err)
	}
}

func TestCheck_RejectsNilTreeAndUnsupportedPlatform(t *testing.T) {
	if err := closure.Check(nil, "linux/amd64"); err == nil {
		t.Fatal("expected an error for a nil tree")
	}
	if err := closure.Check(vfs.New(), "linux/riscv64"); err == nil {
		t.Fatal("expected an error for an unsupported platform")
	}
}

func TestCheck_ReportsFailuresInPathOrder(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/bin/b", build(t, elfSpec{needed: []string{"libb.so"}}))
	add(t, tree, "/usr/bin/a", build(t, elfSpec{needed: []string{"liba.so"}}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil {
		t.Fatal("expected failures")
	}
	if strings.Index(err.Error(), "/usr/bin/a") > strings.Index(err.Error(), "/usr/bin/b") {
		t.Fatalf("failures are not in path order: %v", err)
	}
}

func TestCheck_RejectsUnloadableDependencies(t *testing.T) {
	const interp = "/lib64/ld-linux-x86-64.so.2"
	for _, test := range []struct {
		name string
		body []byte
	}{
		{"linker script", []byte("GROUP ( libc.so.6 )")},
		{"wrong machine", build(t, elfSpec{machine: machineARM64})},
		{"no load segment", build(t, elfSpec{})},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.name == "no load segment" {
				binary.LittleEndian.PutUint32(test.body[64:], 0)
			}
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", build(t, elfSpec{interpreter: interp, needed: []string{"libc.so.6"}}))
			add(t, tree, interp, test.body)
			add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", test.body)
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), "/usr/bin/app: interpreter "+interp+":") ||
				!strings.Contains(err.Error(), "/usr/bin/app: needs libc.so.6 (") {
				t.Fatalf("Check = %v; want interpreter and library errors", err)
			}
		})
	}
}

// The kernel reads exactly p_filesz bytes of PT_INTERP and refuses the object
// unless the segment ends in NUL, so an unterminated segment must not pass
// closure: execve would fail with ENOEXEC at process startup.
func TestCheck_RejectsUnterminatedInterpreterSegment(t *testing.T) {
	app := build(t, elfSpec{interpreter: "/lib64/ld-linux-x86-64.so.2"})
	// PT_INTERP is the second program header of a test object with an
	// interpreter; flip the segment's last byte away from NUL.
	const phdrInterp = 64 + 56 // ehsize + 1*phentsize
	off := binary.LittleEndian.Uint64(app[phdrInterp+8:])
	size := binary.LittleEndian.Uint64(app[phdrInterp+32:])
	app[off+size-1] = 'x'
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", app)
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/usr/bin/app: PT_INTERP segment is not NUL-terminated") {
		t.Fatalf("error = %v, want an unterminated PT_INTERP rejection", err)
	}
}

// A PT_INTERP segment larger than PATH_MAX is one the kernel refuses outright,
// so a reader that truncates at its own cap must not accept it either.
func TestCheck_RejectsOversizedInterpreterSegment(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: strings.Repeat("a", 4096), // plus the NUL exceeds PATH_MAX
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "not one the kernel accepts") {
		t.Fatalf("error = %v, want an oversized PT_INTERP rejection", err)
	}
}

// execve opens the interpreter for execution, so a valid loader installed
// without an execute bit must be reported, not accepted.
func TestCheck_RejectsNonExecutableInterpreter(t *testing.T) {
	const interp = "/lib64/ld-linux-x86-64.so.2"
	tree := vfs.New()
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", build(t, elfSpec{}))
	addLibrary(t, tree, interp, build(t, elfSpec{})) // mode 0o644: no execute bit
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: interp,
		needed:      []string{"libc.so.6"},
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil ||
		!strings.Contains(err.Error(), "/usr/bin/app: interpreter "+interp+": program interpreter is not executable") {
		t.Fatalf("error = %v, want a non-executable interpreter rejection", err)
	}
}

func TestCheck_RejectsPIEAsLibrary(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", build(t, elfSpec{needed: []string{"libc.so.6"}}))
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", build(t, elfSpec{pie: true}))
	if err := closure.Check(tree, "linux/amd64"); err == nil ||
		!strings.Contains(err.Error(), "ELF executable cannot be loaded as a library") {
		t.Fatalf("Check = %v; want PIE rejection", err)
	}
}

func TestCheck_DirectoriesAreNotLibrariesOrInterpreters(t *testing.T) {
	tree := vfs.New()
	if err := tree.Dir("/usr/lib/x86_64-linux-gnu/libc.so.6", vfs.Attrs{Mode: 0o755, Origin: origin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if err := tree.Dir("/lib64/ld-linux-x86-64.so.2", vfs.Attrs{Mode: 0o755, Origin: origin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libc.so.6", "/usr/lib/x86_64-linux-gnu/libc.so.6"},
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil {
		t.Fatal("expected failures")
	}
	for _, want := range []string{
		"interpreter /lib64/ld-linux-x86-64.so.2 is missing",
		"needs libc.so.6, which is not in the image",
		"needs /usr/lib/x86_64-linux-gnu/libc.so.6, which is not in the image",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %q, want %q", err, want)
		}
	}
}

// The executable's RPATH reaches the end of a chain, not only the objects it loads
// directly: app -> liba -> libb -> libc all search through it.
func TestCheck_InheritsRpathThroughTheWholeChain(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/libc.so.3", build(t, elfSpec{}))
	add(t, tree, "/custom/libb.so.2", build(t, elfSpec{needed: []string{"libc.so.3"}}))
	add(t, tree, "/custom/liba.so.1", build(t, elfSpec{needed: []string{"libb.so.2"}}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"liba.so.1"},
		rpath:       "/custom",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

// An object that carries DT_RUNPATH has its DT_RPATH disabled, so it passes nothing
// on: children must not find their dependencies through the suppressed RPATH.
func TestCheck_SuppressedRpathIsNotInherited(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/liby.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/libx.so.1", build(t, elfSpec{needed: []string{"liby.so.2"}}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/custom",
		runpath:     "/opt/app/lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/custom/libx.so.1: needs liby.so.2") {
		t.Fatalf("error = %v", err)
	}
}

// A child's own DT_RUNPATH suppresses the RPATH it inherits: it searches only its
// own directories.
func TestCheck_ChildRunpathSuppressesInheritedRpath(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/custom/liby.so.2", build(t, elfSpec{}))
	add(t, tree, "/opt/app/lib/libx.so.1", build(t, elfSpec{
		needed:  []string{"liby.so.2"},
		runpath: "$ORIGIN",
	}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/custom:/opt/app/lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/opt/app/lib/libx.so.1: needs liby.so.2") {
		t.Fatalf("error = %v", err)
	}
}

// glibc searches the requesting object's own DT_RPATH before the RPATH it
// inherited from its loader, so when both hold the same library name, the
// object's own copy is the one loaded and the one that must be valid. Both
// copies must be loadable to prove that: glibc skips a candidate whose machine
// does not match and keeps searching, so an incompatible file cannot mark
// which copy won. The copies differ only in their own dependencies instead.
func TestCheck_OwnRpathTakesPrecedenceOverInherited(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	// The own-RPATH copy is sound; the inherited copy needs a library the image
	// does not hold, so the check passes only if the own copy is the one loaded.
	addLibrary(t, tree, "/own/liby.so.2", build(t, elfSpec{}))
	addLibrary(t, tree, "/inherited/liby.so.2", build(t, elfSpec{needed: []string{"libabsent.so.9"}}))
	addLibrary(t, tree, "/usr/lib/x86_64-linux-gnu/libx.so.1", build(t, elfSpec{
		needed: []string{"liby.so.2"},
		rpath:  "/own",
	}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/inherited",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("the own RPATH copy is the one loaded, so the check must pass: %v", err)
	}
}

// The precedence runs the other way too: when the own-RPATH copy is the broken
// one and the inherited copy is sound, the loader still selects the own copy,
// so the defect must be reported against it. Both copies are loadable, because
// glibc would skip an incompatible candidate and find the sound one later; the
// own copy marks itself broken through its own missing dependency.
func TestCheck_OwnRpathShadowsASoundInheritedCopy(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	addLibrary(t, tree, "/own/liby.so.2", build(t, elfSpec{needed: []string{"libabsent.so.9"}}))
	addLibrary(t, tree, "/inherited/liby.so.2", build(t, elfSpec{}))
	addLibrary(t, tree, "/usr/lib/x86_64-linux-gnu/libx.so.1", build(t, elfSpec{
		needed: []string{"liby.so.2"},
		rpath:  "/own",
	}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/inherited",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/own/liby.so.2: needs libabsent.so.9") {
		t.Fatalf("error = %v, want the own-RPATH copy reported", err)
	}
}

// The inherited chain is walked from the nearest loader toward the oldest
// ancestor: app -> liba -> libb searches liba's RPATH before app's. When both
// hold the same library name, the nearer loader's copy is the one loaded.
func TestCheck_InheritedChainWalksFromNearestLoader(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	// libb has no RPATH of its own, so its dependency resolves through the chain:
	// liba's /mid first, app's /root second. Both copies are loadable, because
	// glibc skips an incompatible candidate rather than stopping at it; the /root
	// copy needs a library the image does not hold, so the check passes only if
	// the /mid copy is the one loaded.
	addLibrary(t, tree, "/mid/liby.so.2", build(t, elfSpec{}))
	addLibrary(t, tree, "/root/liby.so.2", build(t, elfSpec{needed: []string{"libabsent.so.9"}}))
	addLibrary(t, tree, "/mid/libb.so.2", build(t, elfSpec{needed: []string{"liby.so.2"}}))
	addLibrary(t, tree, "/root/liba.so.1", build(t, elfSpec{
		needed: []string{"libb.so.2"},
		rpath:  "/mid",
	}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"liba.so.1"},
		rpath:       "/root",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("the nearest loader's RPATH is searched first, so the check must pass: %v", err)
	}
}

// Distribution packages ship ELF test fixtures that no loader will ever map.
// Go's source tree alone carries objects for a dozen machines; treating them as
// image executables rejects a correct image.
func TestCheck_IgnoresObjectsTheLoaderCannotReach(t *testing.T) {
	tree := completeTree(t)
	if err := tree.File("/usr/share/go/src/debug/elf/testdata/mips64.obj", staticELF(t),
		vfs.Attrs{Mode: 0o644, Origin: origin}); err != nil {
		t.Fatalf("File: %v", err)
	}
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("a non-executable fixture was inspected: %v", err)
	}
}

// The exemption is about reachability, not about ELF magic: a library the loader
// maps must still match the platform, even though nothing marks it executable.
func TestCheck_StillChecksALibraryTheLoaderMaps(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", build(t, elfSpec{}))
	add(t, tree, "/usr/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	addLink(t, tree, "/lib64", "usr/lib64")
	// A 32-bit library that libm is loaded from: the chain reaches it, so it must
	// match the platform even though no execute bit marks it.
	if err := tree.File("/usr/lib/x86_64-linux-gnu/libm.so.6", staticELF(t),
		vfs.Attrs{Mode: 0o644, Origin: origin}); err != nil {
		t.Fatalf("File: %v", err)
	}
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libc.so.6", "libm.so.6"},
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "libm.so.6") {
		t.Fatalf("error = %v", err)
	}
}

// A non-executable file that looks like a program is a package fixture, not a
// loader root: the loader never runs it, so the chain it would start must not be
// walked and its dependencies must not be reported as image defects.
func TestCheck_NonExecutableFixtureIsNotALoaderRoot(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	addLibrary(t, tree, "/opt/app/lib/libshared.so.1", build(t, elfSpec{needed: []string{"libprivate.so.2"}}))
	if err := tree.File("/usr/share/go/src/fixture", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libshared.so.1"},
		rpath:       "/opt/app/lib",
	}), vfs.Attrs{Mode: 0o644, Origin: origin}); err != nil {
		t.Fatalf("File: %v", err)
	}
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("a fixture seeded traversal: %v", err)
	}
}

// The same fixture becomes reachable once an executable asks for it by name, and
// then its dependencies are judged like any other object's.
func TestCheck_FixtureReachedAsADependencyIsChecked(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	addLibrary(t, tree, "/opt/app/lib/libshared.so.1", build(t, elfSpec{needed: []string{"libprivate.so.2"}}))
	add(t, tree, "/optapp/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libshared.so.1"},
		rpath:       "/opt/app/lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "needs libprivate.so.2") {
		t.Fatalf("error = %v", err)
	}
}

// The chain check judges a dependency the way the object's own check does: a file
// that exists but cannot be loaded is not a dependency the loader can use.
func TestCheck_ChainRejectsUnloadableDependency(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/opt/app/lib/libx.so.1", build(t, elfSpec{needed: []string{"liby.so.2"}}))
	add(t, tree, "/custom/liby.so.2", build(t, elfSpec{machine: machineARM64}))
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		// Two roots reach libx through different chains, so the second chain is
		// checked rather than expanded.
		rpath: "/opt/app/lib",
	}))
	add(t, tree, "/opt/app/bin/other", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/opt/app/lib:/custom",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/opt/app/lib/libx.so.1: needs liby.so.2 (/custom/liby.so.2)") {
		t.Fatalf("error = %v", err)
	}
}

// Reachability follows only files the loader can map: a dependency that exists but
// cannot be loaded is reported where it is needed, and the walk neither expands it
// nor judges it as a reached object, so nothing behind it is reported either.
func TestCheck_ReachabilityDoesNotFollowAnUnloadableFile(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	// Named by the executable and present as a file, but a foreign machine, so
	// the loader refuses to map it; its own missing dependency must not surface.
	addLibrary(t, tree, "/opt/app/lib/libx.so.1", build(t, elfSpec{
		machine: machineARM64,
		needed:  []string{"liby.so.2"},
	}))
	add(t, tree, "/usr/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/opt/app/lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "/usr/bin/app: needs libx.so.1 (/opt/app/lib/libx.so.1)") {
		t.Fatalf("error = %v, want the unloadable dependency reported at the executable", err)
	}
	if strings.Contains(err.Error(), "liby.so.2") ||
		strings.Contains(err.Error(), "/opt/app/lib/libx.so.1:") {
		t.Fatalf("reachability followed a file that cannot be loaded: %v", err)
	}
}

// Two executables can load the same library, and each brings its own RPATH. The
// library's dependency is reachable through one of them only, so a single chain
// recorded for the library across the whole image would accept the other loader's
// process, where the dependency cannot be found.
func TestCheck_InheritsPerLoaderNotPerImage(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/shared/libshared.so.1", build(t, elfSpec{needed: []string{"libprivate.so.2"}}))
	add(t, tree, "/one/libprivate.so.2", build(t, elfSpec{}))
	add(t, tree, "/optapp/bin/first", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libshared.so.1"},
		rpath:       "/shared:/one",
	}))
	add(t, tree, "/optapp/bin/second", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libshared.so.1"},
		rpath:       "/shared",
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "not found by the search path reaching it from /optapp/bin/second") {
		t.Fatalf("error = %v", err)
	}
}

// Two executables can share a library and carry different inherited RPATHs. Each
// process searches its own chain, so the library that chain selects is the one whose
// dependencies that process must satisfy. Here the second executable's chain shadows
// libz with a copy that needs a library of its own, and only that copy is missing it.
// The libraries are not executable, as in a real image, so they are only judged where
// a chain reaches them.
func TestCheck_EachExecutableSearchesItsOwnChain(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	// The ordinary copy the first executable finds: its dependencies are complete.
	addLibrary(t, tree, "/opt/app/lib/libz.so.3", build(t, elfSpec{}))
	// The copy the second executable's chain selects, which needs a library it cannot
	// find. Only the second executable loads it.
	addLibrary(t, tree, "/custom/libz.so.3", build(t, elfSpec{needed: []string{"liby.so.2"}}))
	addLibrary(t, tree, "/opt/app/lib/libx.so.1", build(t, elfSpec{needed: []string{"libz.so.3"}}))
	add(t, tree, "/opt/app/bin/a", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/opt/app/lib",
	}))
	add(t, tree, "/opt/app/bin/b", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libx.so.1"},
		rpath:       "/custom:/opt/app/lib",
	}))
	err := closure.Check(tree, "linux/amd64")
	want := "/custom/libz.so.3: needs liby.so.2"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %v, want %q", err, want)
	}
}

// A search path of repeated $ORIGIN tokens would materialize the object
// directory once per token, so the expanded total is capped at the metadata
// size limit before substitution: the object is refused, not expanded.
func TestCheck_RejectsSearchPathExpansionBeyondLimit(t *testing.T) {
	// A long object directory keeps the raw path small while the expanded
	// total crosses the limit: 8300 "$ORIGIN" tokens under a ~1 KiB directory
	// expand past 8 MiB from a raw path of about 58 KiB.
	dir := "/" + strings.Repeat("d", 1023)
	app := dir + "/app"
	tree := vfs.New()
	add(t, tree, app, build(t, elfSpec{
		needed:  []string{"libc.so.6"},
		runpath: strings.Repeat("$ORIGIN", 8300),
	}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "expanded ELF search path exceeds the size limit") {
		t.Fatalf("error = %v, want the expanded search path limit", err)
	}

	// The same shape whose expansion stays within the limit is not refused
	// for this reason; it still fails on the library it names.
	tree = vfs.New()
	add(t, tree, app, build(t, elfSpec{
		needed:  []string{"libc.so.6"},
		runpath: strings.Repeat("$ORIGIN", 100),
	}))
	err = closure.Check(tree, "linux/amd64")
	if err != nil && strings.Contains(err.Error(), "expanded ELF search path exceeds the size limit") {
		t.Fatalf("error = %v, want no expanded-search-path limit", err)
	}
}

// The inherited chain is carried as a persistent list, so a long chain costs
// one allocation per directory instead of a copy of the whole chain per step,
// and the executable's RPATH still reaches the end of it.
func TestCheck_InheritsRpathThroughALongChain(t *testing.T) {
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	const depth = 64
	addLibrary(t, tree, "/custom/lib0.so.1", build(t, elfSpec{}))
	for i := 1; i <= depth; i++ {
		addLibrary(t, tree, "/custom/lib"+strconv.Itoa(i)+".so.1",
			build(t, elfSpec{needed: []string{"lib" + strconv.Itoa(i-1) + ".so.1"}}))
	}
	add(t, tree, "/opt/app/bin/app", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"lib" + strconv.Itoa(depth) + ".so.1"},
		rpath:       "/custom",
	}))
	if err := closure.Check(tree, "linux/amd64"); err != nil {
		t.Fatalf("Check: %v", err)
	}
}

// The inherited chain is charged as it is walked, and a chain that crosses the
// search path budget is reported for the executable that carries it. Two
// executables reach libA.so here: the second one's own expansion stays within
// the limit (repeated $ORIGIN under a ~1 KiB directory), so its chain is
// carried, and the chain combined with libA's own RPATH crosses the limit when
// it reaches libA from that executable. The raw paths stay small; only the
// inherited total is large.
func TestCheck_ReportsInheritedChainBeyondLimit(t *testing.T) {
	deep1 := "/" + strings.Repeat("d", 1023)
	deep2 := "/" + strings.Repeat("e", 1023)
	tree := vfs.New()
	add(t, tree, "/lib64/ld-linux-x86-64.so.2", build(t, elfSpec{}))
	add(t, tree, "/usr/lib/x86_64-linux-gnu/libc.so.6", build(t, elfSpec{}))
	add(t, tree, deep1+"/app1", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libA.so"},
		rpath:       "$ORIGIN",
	}))
	add(t, tree, deep2+"/app2", build(t, elfSpec{
		interpreter: "/lib64/ld-linux-x86-64.so.2",
		needed:      []string{"libA.so"},
		rpath:       strings.Repeat("$ORIGIN", 7000),
	}))
	addLibrary(t, tree, "/lib/libA.so", build(t, elfSpec{
		needed: []string{"shared.so"},
		rpath:  strings.Repeat("d", 4<<20),
	}))
	addLibrary(t, tree, "/lib/shared.so", build(t, elfSpec{needed: []string{"libc.so.6"}}))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "expanded ELF search path exceeds the size limit") {
		t.Fatalf("error = %v, want the expanded search path limit", err)
	}
}

// A compressed section states its own uncompressed size, so a small file can ask the
// parser for gigabytes. Refusing the claim keeps that an error in the image, where
// letting debug/elf believe it would end the process instead.
func TestCheck_RejectsCompressedMetadataBeyondLimit(t *testing.T) {
	// A section whose header claims this much expands to more than any image needs.
	const huge = 1 << 30
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
	}{
		{
			name: "section name table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				// Section 3 is .shstrtab; claim it as compressed and oversized.
				shdr := uint64(len(out)) - 64
				binary.LittleEndian.PutUint64(out[shdr+8:], shfCompressed)
				binary.LittleEndian.PutUint64(out[shdr+32:], huge)
				return out
			},
		},
		{
			name: "dynamic string table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				// Section 2 is .dynstr, which .dynamic links to.
				shoff := binary.LittleEndian.Uint64(out[40:])
				shdr := shoff + 2*64
				binary.LittleEndian.PutUint64(out[shdr+8:], shfCompressed)
				binary.LittleEndian.PutUint64(out[shdr+32:], huge)
				return out
			},
		},
		{
			name: "legacy compressed section name table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				// A legacy-compressed section states its size after the "ZLIB"
				// magic at the start of its data, with no SHF_COMPRESSED flag.
				putZlibClaim(out, sectionOffset(out, 3), huge)
				return out
			},
		},
		{
			name: "legacy compressed dynamic section",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				renameSection(out, ".dynamic", ".zdebug")
				putZlibClaim(out, sectionOffset(out, 1), huge)
				return out
			},
		},
		{
			name: "legacy compressed dynamic string table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				renameSection(out, ".dynstr", ".zdebug")
				putZlibClaim(out, sectionOffset(out, 2), huge)
				return out
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", tc.object(t))
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), "compressed ELF metadata exceeds the size limit") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// sectionOffset returns the file offset of the data of one section of a test object.
func sectionOffset(out []byte, index int) uint64 {
	shoff := binary.LittleEndian.Uint64(out[40:])
	return binary.LittleEndian.Uint64(out[shoff+uint64(index)*64+24:])
}

// putZlibClaim writes a legacy compression header claiming the given uncompressed
// size at the start of a section's data.
func putZlibClaim(out []byte, offset, claim uint64) {
	copy(out[offset:], "ZLIB")
	binary.BigEndian.PutUint64(out[offset+4:], claim)
}

// renameSection rewrites one section name in the section name table, keeping the
// table's layout, so the renamed section keeps its header.
func renameSection(out []byte, old, repl string) {
	i := bytes.Index(out, []byte(old+"\x00"))
	if i < 0 {
		panic("test object has no section named " + old)
	}
	copy(out[i:], repl+"\x00")
}

// A dynamic section may repeat a string entry, and every repetition copies the
// string out of the string table again, so the copied total is a sum that the
// per-section caps alone do not bound.
func TestCheck_RejectsExcessiveCopiedDynamicStrings(t *testing.T) {
	// Two entries naming one 5 MiB string copy 10 MiB together, while each section
	// stays within the limit on its own.
	duplicateNeeded := func(t *testing.T, nameLen int) []byte {
		t.Helper()
		out := build(t, elfSpec{needed: []string{strings.Repeat("a", nameLen)}})
		// Point the terminating DT_NULL entry at the same string as DT_NEEDED.
		dynamicOff := sectionOffset(out, 1)
		binary.LittleEndian.PutUint64(out[dynamicOff+16:], dynNeeded)
		binary.LittleEndian.PutUint64(out[dynamicOff+24:], 1)
		return out
	}

	tree := vfs.New()
	add(t, tree, "/usr/bin/app", duplicateNeeded(t, 5<<20))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "copied dynamic strings exceed the size limit") {
		t.Fatalf("error = %v", err)
	}

	// The same shape whose copies stay within the limit is not refused for this
	// reason; it still fails on the library it names.
	tree = vfs.New()
	add(t, tree, "/usr/bin/app", duplicateNeeded(t, 3<<20))
	err = closure.Check(tree, "linux/amd64")
	if err != nil && strings.Contains(err.Error(), "copied dynamic strings exceed the size limit") {
		t.Fatalf("error = %v, want no copied-strings limit", err)
	}
}

// A section read as it lies has no compression claim, but the parser still reads it
// in full: the section names are copied out of the name table while the file is
// parsed, before any post-parse guard runs, and the dynamic section and its string
// table are read by the preflight itself. A plain size beyond the limit is refused
// for that reason, not left to a read that fails only after the fact.
func TestCheck_RejectsUncompressedMetadataBeyondLimit(t *testing.T) {
	const huge = 1 << 30
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
	}{
		{
			name: "section name table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				// Section 3 is .shstrtab, the last section header of the object.
				shdr := uint64(len(out)) - 64
				binary.LittleEndian.PutUint64(out[shdr+32:], huge)
				return out
			},
		},
		{
			name: "dynamic section",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				// Section 1 is .dynamic.
				shdr := shoffOf(out) + 1*64
				binary.LittleEndian.PutUint64(out[shdr+32:], huge)
				return out
			},
		},
		{
			name: "dynamic string table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{needed: []string{"libc.so.6"}})
				// Section 2 is .dynstr, which .dynamic links to.
				shdr := shoffOf(out) + 2*64
				binary.LittleEndian.PutUint64(out[shdr+32:], huge)
				return out
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", tc.object(t))
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), "uncompressed ELF metadata exceeds the size limit") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

// unterminatedStrings rewrites a test object so that every string after the first
// byte of its dynamic string table runs to the table's end without a terminator,
// and points every dynamic entry at that first string, so each entry scans the
// whole table instead of stopping at a NUL.
func unterminatedStrings(t *testing.T, nameLen int) []byte {
	t.Helper()
	out := build(t, elfSpec{needed: []string{strings.Repeat("a", nameLen), "b"}})
	dynamicOff := sectionOffset(out, 1)
	// The second DT_NEEDED and the terminating DT_NULL both name the first string.
	binary.LittleEndian.PutUint64(out[dynamicOff+16+8:], 1)
	binary.LittleEndian.PutUint64(out[dynamicOff+32:], dynNeeded)
	binary.LittleEndian.PutUint64(out[dynamicOff+32+8:], 1)
	dynstrOff := sectionOffset(out, 2)
	dynstrSize := binary.LittleEndian.Uint64(out[shoffOf(out)+2*64+32:])
	for i := dynstrOff + 1; i < dynstrOff+dynstrSize; i++ {
		if out[i] == 0 {
			out[i] = 'a'
		}
	}
	return out
}

func shoffOf(out []byte) uint64 { return binary.LittleEndian.Uint64(out[40:]) }

// A dynamic string table whose strings never terminate makes every string entry
// rescan the table to its end, so the scan work is bounded like the copies rather
// than trusted: three entries over a full-size table scan far more than the work
// limit while copying nothing.
func TestCheck_RejectsExcessiveDynamicStringScan(t *testing.T) {
	// The string table fills the whole size limit, and all three string entries
	// point at its first byte, whose string has no terminator any more.
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", unterminatedStrings(t, 8<<20-4))
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "dynamic string scan exceeds the work limit") {
		t.Fatalf("error = %v", err)
	}

	// The same shape whose scans stay within the work limit is not refused for
	// this reason.
	tree = vfs.New()
	add(t, tree, "/usr/bin/app", unterminatedStrings(t, 4<<20-4))
	err = closure.Check(tree, "linux/amd64")
	if err != nil && strings.Contains(err.Error(), "dynamic string scan exceeds the work limit") {
		t.Fatalf("error = %v, want no scan-work limit", err)
	}
}

// The parser copies one section name out of the name table per section header while
// it parses, before any post-parse guard runs, so a header table that points every
// section at the same long name copies that name once per section. The table's own
// cap does not bound that cumulative copy, so the preflight bounds the section count
// times the table's expanded size, read from the raw headers before the parse runs.
// The sizes below are claims in headers only, so the test allocates nothing near
// what it refuses.
func TestCheck_RejectsExcessiveCopiedSectionNames(t *testing.T) {
	// Nine section headers over a name table claiming one mebibyte would copy nine
	// mebibytes of names in total, while the table itself stays within the limit.
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
	}{
		{
			name: "plain name table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				binary.LittleEndian.PutUint16(out[60:], 9) // e_shnum
				// Section 3 is .shstrtab.
				shdr := shoffOf(out) + 3*64
				binary.LittleEndian.PutUint64(out[shdr+32:], 1<<20)
				return out
			},
		},
		{
			name: "compressed name table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				binary.LittleEndian.PutUint16(out[60:], 9)
				shdr := shoffOf(out) + 3*64
				binary.LittleEndian.PutUint64(out[shdr+8:], shfCompressed)
				binary.LittleEndian.PutUint64(out[shdr+32:], 24) // small compressed size
				// The compression header at the section data claims 1 MiB uncompressed.
				chdr := sectionOffset(out, 3)
				binary.LittleEndian.PutUint32(out[chdr:], 1) // ELFCOMPRESS_ZLIB
				binary.LittleEndian.PutUint64(out[chdr+8:], 1<<20)
				return out
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", tc.object(t))
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), "copied section names exceed the size limit") {
				t.Fatalf("error = %v", err)
			}
		})
	}

	// The same shape whose copies stay within the limit is not refused for this
	// reason: four sections over a table claiming two mebibytes is exactly the
	// limit. The object still fails, because the claimed table is not really in
	// the file, but not for the copied-names reason.
	out := build(t, elfSpec{})
	binary.LittleEndian.PutUint64(out[shoffOf(out)+3*64+32:], 2<<20)
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", out)
	err := closure.Check(tree, "linux/amd64")
	if err != nil && strings.Contains(err.Error(), "copied section names exceed the size limit") {
		t.Fatalf("error = %v, want no copied-names limit", err)
	}
}

// An unflagged section name table is read raw by the parser — it has to be, to
// learn the section names that would mark the table .zdebug* — so a legacy
// "ZLIB" claim in it is not a size the parse expands to. The copied-names bound
// is charged the table's raw size, not the claim: nine headers over a one-mebibyte
// raw table holding a one-byte claim would copy nine mebibytes of names, which
// the claim alone hides. The sizes below are header claims only, so the test
// allocates nothing near what it refuses.
func TestCheck_RejectsCopiedSectionNamesChargedTheRawNameTable(t *testing.T) {
	out := build(t, elfSpec{})
	binary.LittleEndian.PutUint16(out[60:], 9) // e_shnum
	shdr := shoffOf(out) + 3*64
	// Section 3 is .shstrtab: one mebibyte raw, with a legacy claim of one byte.
	binary.LittleEndian.PutUint64(out[shdr+32:], 1<<20)
	putZlibClaim(out, sectionOffset(out, 3), 1)
	tree := vfs.New()
	add(t, tree, "/usr/bin/app", out)
	err := closure.Check(tree, "linux/amd64")
	if err == nil || !strings.Contains(err.Error(), "copied section names exceed the size limit") {
		t.Fatalf("error = %v", err)
	}
}

// The complete header tables are located entirely by header fields, so before
// the parse trusts them each table's full extent — offset plus count times entry
// size — must end within the bytes the file actually holds. The extents below
// are claims in header fields only, so the test allocates nothing near them.
func TestCheck_RejectsHeaderTableBeyondTheFile(t *testing.T) {
	tests := []struct {
		name   string
		object func(t *testing.T) []byte
	}{
		{
			name: "section header table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				// Nine section headers where the file holds four.
				binary.LittleEndian.PutUint16(out[60:], 9) // e_shnum
				return out
			},
		},
		{
			name: "program header table",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				binary.LittleEndian.PutUint16(out[56:], 200) // e_phnum
				return out
			},
		},
		{
			name: "section table offset past the end",
			object: func(t *testing.T) []byte {
				t.Helper()
				out := build(t, elfSpec{})
				binary.LittleEndian.PutUint64(out[40:], uint64(len(out))+1<<20) // e_shoff
				return out
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := vfs.New()
			add(t, tree, "/usr/bin/app", tc.object(t))
			err := closure.Check(tree, "linux/amd64")
			if err == nil || !strings.Contains(err.Error(), "ELF header table extends beyond the end of the file") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
