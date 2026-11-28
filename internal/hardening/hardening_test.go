package hardening_test

import (
	"fmt"
	"io/fs"
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/hardening"
	"github.com/matt-mai/vapor/internal/schema/policy"
	"github.com/matt-mai/vapor/internal/vfs"
)

var packageOrigin = vfs.Origin{Package: "pkg", Slice: "pkg_slice", Path: "slices/pkg.yaml"}

func enabled() policy.Hardening {
	yes := true
	return policy.Hardening{StripDocs: &yes, StripShells: &yes, StripAptDpkg: &yes, RemoveSUIDSGID: &yes}
}

func disabled() policy.Hardening {
	no := false
	return policy.Hardening{StripDocs: &no, StripShells: &no, StripAptDpkg: &no, RemoveSUIDSGID: &no}
}

// mergedTree builds a tree whose /bin, /sbin and /lib are links into /usr.
func mergedTree(t *testing.T) *vfs.Tree {
	t.Helper()
	tree := vfs.New()
	for _, dir := range []string{"/usr/bin", "/usr/sbin", "/usr/lib", "/usr/share/doc"} {
		if err := tree.Dir(dir, vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
			t.Fatalf("Dir %s: %v", dir, err)
		}
	}
	for _, link := range []struct{ path, target string }{
		{"/bin", "usr/bin"},
		{"/sbin", "usr/sbin"},
		{"/lib", "usr/lib"},
	} {
		if err := tree.Symlink(link.path, link.target, vfs.Attrs{Origin: packageOrigin}); err != nil {
			t.Fatalf("Symlink %s: %v", link.path, err)
		}
	}
	return tree
}

func addFile(t *testing.T, tree *vfs.Tree, p string, mode fs.FileMode, origin vfs.Origin) {
	t.Helper()
	if err := tree.File(p, []byte("x"), vfs.Attrs{Mode: mode, Origin: origin}); err != nil {
		t.Fatalf("File %s: %v", p, err)
	}
}

func exists(tree *vfs.Tree, p string) bool {
	_, ok := tree.Lookup(p)
	return ok
}

func TestApply_RemovesEnabledInventories(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/bin/dash", 0o755, packageOrigin)
	addFile(t, tree, "/usr/bin/busybox", 0o755, packageOrigin)
	addFile(t, tree, "/usr/bin/myshell", 0o755, packageOrigin)
	addFile(t, tree, "/usr/bin/apt-get", 0o755, packageOrigin)
	addFile(t, tree, "/usr/bin/dpkg-reconfigure", 0o755, packageOrigin)
	if err := tree.Symlink("/usr/bin/ash", "busybox", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/bin/dash", "/usr/bin/ash", "/usr/bin/apt-get"} {
		if exists(tree, p) {
			t.Fatalf("%s was not removed", p)
		}
	}
	for _, p := range []string{"/usr/bin/busybox", "/usr/bin/myshell", "/usr/bin/dpkg-reconfigure"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed", p)
		}
	}
}

func TestApply_UnmergedUsrAndAbsentPaths(t *testing.T) {
	tree := vfs.New()
	addFile(t, tree, "/bin/dash", 0o755, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/bin/dash") {
		t.Fatal("/bin/dash was not removed")
	}

	tree = vfs.New()
	addFile(t, tree, "/usr/bin/bash", 0o755, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/bin/bash") {
		t.Fatal("/usr/bin/bash was not removed")
	}
}

func TestApply_LeavesADirectoryAtAnInventoryPath(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/bin/sh", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/bin/sh/keep", 0o644, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !exists(tree, "/usr/bin/sh/keep") {
		t.Fatal("a directory at an inventory path was removed")
	}
}

func TestApply_DocumentationAndCopyright(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/app/copyright", 0o644, packageOrigin)
	addFile(t, tree, "/usr/share/doc/app/README", 0o644, packageOrigin)
	addFile(t, tree, "/usr/share/doc/app/sub/copyright", 0o644, packageOrigin)
	if err := tree.Dir("/usr/share/man/man1", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/man/man1/app.1", 0o644, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !exists(tree, "/usr/share/doc/app/copyright") {
		t.Fatal("copyright notice was removed")
	}
	for _, p := range []string{"/usr/share/doc/app/README", "/usr/share/doc/app/sub/copyright", "/usr/share/man/man1/app.1", "/usr/share/man/man1"} {
		if exists(tree, p) {
			t.Fatalf("%s was not removed", p)
		}
	}
	if !exists(tree, "/usr/share/doc/app") {
		t.Fatal("directory holding a copyright notice was removed")
	}
}

// A notice is often a link into another documentation directory. Removing the
// target would leave the notice dangling without any error, so the target has to
// survive with it.
func TestApply_KeepsTheTargetOfACopyrightLink(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/upstream/NOTICE", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/app/copyright", "../upstream/NOTICE",
		vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app/copyright", "/usr/share/doc/upstream/NOTICE"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed", p)
		}
	}
}

// A chain of links keeps every hop, because removing an intermediate link breaks
// the notice just as surely as removing its target.
func TestApply_KeepsACopyrightLinkChain(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/LICENSE", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/NOTICE", "/usr/share/LICENSE", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app/copyright", "../NOTICE", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app/copyright", "/usr/share/doc/NOTICE", "/usr/share/LICENSE"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed", p)
		}
	}
}

// Many notices, each following its own multi-hop chain, walk the notice code once
// per hop: the hop budget is a plain entry count, not a whole-tree snapshot, so
// the pass stays linear in the tree size instead of re-sorting it per hop.
func TestApply_KeepsManyCopyrightLinkChains(t *testing.T) {
	const notices = 64
	tree := manyChainsTree(t, notices)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for i := range notices {
		pkg := fmt.Sprintf("/usr/share/doc/app%d", i)
		for _, p := range []string{pkg + "/copyright", pkg + "/l2", pkg + "/l1", pkg + "/l0"} {
			if !exists(tree, p) {
				t.Fatalf("%s was removed, leaving the notice dangling", p)
			}
		}
	}
	if !exists(tree, "/usr/share/LICENSE") {
		t.Fatal("/usr/share/LICENSE was removed")
	}
}

// manyChainsTree builds a tree of notice packages, each reached through its own
// chain of hop links, all sharing one license file.
func manyChainsTree(t *testing.T, notices int) *vfs.Tree {
	t.Helper()
	tree := mergedTree(t)
	addFile(t, tree, "/usr/share/LICENSE", 0o644, packageOrigin)
	for i := range notices {
		pkg := fmt.Sprintf("/usr/share/doc/app%d", i)
		if err := tree.Dir(pkg, vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
			t.Fatalf("Dir %s: %v", pkg, err)
		}
		for hop := 2; hop >= 0; hop-- {
			target := "/usr/share/LICENSE"
			if hop > 0 {
				target = fmt.Sprintf("l%d", hop-1)
			}
			if err := tree.Symlink(fmt.Sprintf("%s/l%d", pkg, hop), target, vfs.Attrs{Origin: packageOrigin}); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
		}
		if err := tree.Symlink(pkg+"/copyright", "l2", vfs.Attrs{Origin: packageOrigin}); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
	}
	return tree
}

// The survivor assertions above would pass even if the hop budget were computed
// from a per-hop Tree.Entries() sort, so they cannot protect the constant-time
// count. This test measures the allocations the pass pays instead: doubling the
// tree must roughly double them, while a whole-tree sorted snapshot per hop would
// quadruple them.
func TestApply_CopyrightLinkHopBudgetIsACountNotASortedSnapshot(t *testing.T) {
	allocs := func(notices int) float64 {
		return testing.AllocsPerRun(3, func() {
			tree := manyChainsTree(t, notices)
			if err := hardening.Apply(tree, enabled()); err != nil {
				t.Fatalf("Apply: %v", err)
			}
		})
	}
	small := allocs(128)
	large := allocs(256)
	t.Logf("allocations per Apply: %.0f at 128 notices, %.0f at 256 (%.2fx)", small, large, large/small)
	if large >= 3*small {
		t.Fatalf("allocations grew %.2fx when the tree doubled (%.0f -> %.0f); a per-hop sorted snapshot grows ~4x, an entry count ~2x", large/small, small, large)
	}
}

// A link on the way to the target survives too, even when it is a documentation
// directory rather than a hop in the notice's own chain. Removing it removes the only
// path from the notice to its text, which is a dangling notice all the same.
func TestApply_KeepsADirectoryLinkOnThePathToACopyrightTarget(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/other/NOTICE", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/upstream", "other", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app/copyright", "../upstream/NOTICE",
		vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app/copyright", "/usr/share/doc/upstream", "/usr/share/doc/other/NOTICE"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, leaving the notice dangling", p)
		}
	}
}

// A notice whose target the image never had stays a dangling link: hardening is not
// allowed to invent content, and the link validator accepts a missing target.
func TestApply_KeepsADanglingCopyrightLink(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app/copyright", "/usr/share/doc/gone/NOTICE",
		vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !exists(tree, "/usr/share/doc/app/copyright") {
		t.Fatal("dangling copyright link was removed")
	}
}

func TestApply_KeepsAnImplicitDirectoryThatBecomesEmpty(t *testing.T) {
	tree := vfs.New()
	addFile(t, tree, "/usr/share/doc/gone/README", 0o644, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/share/doc/gone/README") {
		t.Fatal("documentation was not removed")
	}
	if !exists(tree, "/usr/share/doc/gone") {
		t.Fatal("implicit directory was removed")
	}
}

func TestApply_ConflictsWithDeclaredEntries(t *testing.T) {
	declared := vfs.Origin{Path: "filesystem.paths"}
	tests := []struct {
		name  string
		build func(*testing.T, *vfs.Tree)
		want  string
	}{
		{
			name: "declared shell",
			build: func(t *testing.T, tree *vfs.Tree) {
				addFile(t, tree, "/usr/bin/dash", 0o755, packageOrigin)
				if err := tree.Declare("/usr/bin/dash", vfs.File, vfs.Attrs{Mode: 0o755, Origin: declared}, ""); err != nil {
					t.Fatalf("Declare: %v", err)
				}
			},
			want: "hardening.strip-shells: /usr/bin/dash is declared in filesystem.paths",
		},
		{
			name: "declared documentation file",
			build: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.Declare("/usr/share/doc/app/README", vfs.File, vfs.Attrs{Mode: 0o644, Origin: declared}, ""); err != nil {
					t.Fatalf("Declare: %v", err)
				}
			},
			want: "hardening.strip-docs: /usr/share/doc/app/README is declared in filesystem.paths",
		},
		{
			name: "declared documentation directory",
			build: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.Declare("/usr/share/man/man1", vfs.Dir, vfs.Attrs{Mode: 0o755, Origin: declared}, ""); err != nil {
					t.Fatalf("Declare: %v", err)
				}
			},
			want: "hardening.strip-docs: /usr/share/man/man1 is declared in filesystem.paths",
		},
		{
			name: "declared directory emptied out",
			build: func(t *testing.T, tree *vfs.Tree) {
				addFile(t, tree, "/usr/share/doc/app/README", 0o644, packageOrigin)
				if err := tree.Declare("/usr/share/doc/app", vfs.Dir, vfs.Attrs{Mode: 0o755, Origin: declared}, ""); err != nil {
					t.Fatalf("Declare: %v", err)
				}
			},
			want: "hardening.strip-docs: /usr/share/doc/app is declared in filesystem.paths",
		},
		{
			name: "synthesized path",
			build: func(t *testing.T, tree *vfs.Tree) {
				addFile(t, tree, "/usr/share/doc/app/README", 0o644,
					vfs.Origin{Path: "filesystem.packages"})
			},
			want: "hardening.strip-docs: /usr/share/doc/app/README was written by filesystem.packages",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := mergedTree(t)
			tc.build(t, tree)
			before := tree.Entries()
			err := hardening.Apply(tree, enabled())
			if err == nil {
				t.Fatal("expected a conflict")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "disable") {
				t.Fatalf("error lacks guidance: %q", err)
			}
			if after := tree.Entries(); len(after) != len(before) {
				t.Fatalf("failed apply changed the tree: %d -> %d entries", len(before), len(after))
			}
		})
	}
}

func TestApply_DeclaredDirectoryWithProtectedContentIsNotAConflict(t *testing.T) {
	declared := vfs.Origin{Path: "filesystem.paths"}
	tree := mergedTree(t)
	addFile(t, tree, "/usr/share/doc/app/copyright", 0o644, packageOrigin)
	addFile(t, tree, "/usr/share/doc/app/README", 0o644, packageOrigin)
	if err := tree.Declare("/usr/share/doc/app", vfs.Dir, vfs.Attrs{Mode: 0o755, Origin: declared}, ""); err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !exists(tree, "/usr/share/doc/app/copyright") || exists(tree, "/usr/share/doc/app/README") {
		t.Fatal("documentation removal was not applied around the declaration")
	}
}

func TestApply_DisabledPassesAreIndependent(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/bin/dash", 0o755, packageOrigin)
	addFile(t, tree, "/usr/share/doc/app/README", 0o644, packageOrigin)
	flags := enabled()
	no := false
	flags.StripDocs = &no
	if err := hardening.Apply(tree, flags); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !exists(tree, "/usr/share/doc/app/README") {
		t.Fatal("strip-docs: false did not keep documentation")
	}
	if exists(tree, "/usr/bin/dash") {
		t.Fatal("disabling strip-docs also disabled strip-shells")
	}
}

func TestApply_PrivilegedBits(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/bin/sudo", fs.ModeSetuid|0o755, packageOrigin)
	addFile(t, tree, "/usr/bin/wall", fs.ModeSetgid|0o755, packageOrigin)
	addFile(t, tree, "/usr/bin/plain", 0o755, packageOrigin)
	if err := tree.Hardlink("/usr/sbin/sudo", "/usr/bin/sudo", packageOrigin); err != nil {
		t.Fatalf("Hardlink: %v", err)
	}
	if err := tree.Declare("/app/tool", vfs.File, vfs.Attrs{Mode: fs.ModeSetuid | 0o755,
		Origin: vfs.Origin{Path: "filesystem.paths"}}, ""); err != nil {
		t.Fatalf("Declare: %v", err)
	}
	if err := tree.Dir("/app/sticky", vfs.Attrs{Mode: fs.ModeSticky | fs.ModeSetgid | 0o777, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, tc := range []struct {
		path string
		want fs.FileMode
	}{
		{"/usr/bin/sudo", 0o755},
		{"/usr/sbin/sudo", 0o755},
		{"/usr/bin/wall", 0o755},
		{"/usr/bin/plain", 0o755},
		{"/app/tool", 0o755},
		{"/app/sticky", fs.ModeSticky | 0o777},
	} {
		entry, ok := tree.Lookup(tc.path)
		if !ok {
			t.Fatalf("%s is missing", tc.path)
		}
		if entry.Mode != tc.want {
			t.Fatalf("%s mode = %v, want %v", tc.path, entry.Mode, tc.want)
		}
	}
}

func TestApply_DisabledPrivilegedPassKeepsBits(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/bin/sudo", fs.ModeSetuid|0o755, packageOrigin)
	flags := enabled()
	no := false
	flags.RemoveSUIDSGID = &no
	if err := hardening.Apply(tree, flags); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if entry, _ := tree.Lookup("/usr/bin/sudo"); entry.Mode != fs.ModeSetuid|0o755 {
		t.Fatalf("mode = %v", entry.Mode)
	}
}

func TestApply_KeepsSynthesizedPackageDatabase(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/bin/dpkg", 0o755, packageOrigin)
	if err := tree.File("/var/lib/dpkg/status", []byte("Package: pkg\n"),
		vfs.Attrs{Mode: 0o644, Origin: vfs.Origin{Path: "filesystem.packages"}}); err != nil {
		t.Fatalf("File: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/bin/dpkg") {
		t.Fatal("/usr/bin/dpkg was not removed")
	}
	if !exists(tree, "/var/lib/dpkg/status") {
		t.Fatal("synthesized package database was removed")
	}
}

func TestApply_RejectsUndefaultedFlagsAndNilTree(t *testing.T) {
	if err := hardening.Apply(nil, enabled()); err == nil {
		t.Fatal("expected an error for a nil tree")
	}
	if err := hardening.Apply(vfs.New(), policy.Hardening{}); err == nil {
		t.Fatal("expected an error for undefaulted flags")
	}
}

func TestApply_IsDeterministic(t *testing.T) {
	build := func() *vfs.Tree {
		tree := mergedTree(t)
		addFile(t, tree, "/usr/bin/dash", 0o755, packageOrigin)
		addFile(t, tree, "/usr/share/doc/app/README", 0o644, packageOrigin)
		addFile(t, tree, "/usr/share/man/man1/app.1", 0o644, packageOrigin)
		return tree
	}
	first, second := build(), build()
	if err := hardening.Apply(first, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if err := hardening.Apply(second, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	a, b := first.Entries(), second.Entries()
	if len(a) != len(b) {
		t.Fatalf("entry counts differ: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Path != b[i].Path || a[i].Mode != b[i].Mode {
			t.Fatalf("entry %d differs: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestApply_AllPassesDisabledChangesNothing(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/bin/dash", fs.ModeSetuid|0o755, packageOrigin)
	before := tree.Entries()
	if err := hardening.Apply(tree, disabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	after := tree.Entries()
	if len(before) != len(after) {
		t.Fatalf("entry counts differ: %d vs %d", len(before), len(after))
	}
	for i := range before {
		if before[i].Path != after[i].Path || before[i].Mode != after[i].Mode {
			t.Fatalf("entry %d changed: %+v vs %+v", i, before[i], after[i])
		}
	}
}

func TestApply_ReportsAnUnresolvableInventoryAncestor(t *testing.T) {
	tree := vfs.New()
	if err := tree.Symlink("/bin", "bin", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	err := hardening.Apply(tree, enabled())
	if err == nil || !strings.Contains(err.Error(), "hardening.strip-shells") {
		t.Fatalf("error = %v", err)
	}
	if !exists(tree, "/bin") {
		t.Fatal("a failed apply changed the tree")
	}
}

func TestApply_RemovesADirectoryWhoseChildrenAreAllRemoved(t *testing.T) {
	tests := []struct {
		name  string
		build func(*vfs.Tree)
	}{
		{"file child", func(tree *vfs.Tree) {
			addFile(t, tree, "/usr/share/doc/gone/README", 0o644, packageOrigin)
		}},
		{"symlink child", func(tree *vfs.Tree) {
			if err := tree.Symlink("/usr/share/doc/gone/link", "/opt/app", vfs.Attrs{Origin: packageOrigin}); err != nil {
				t.Fatalf("Symlink: %v", err)
			}
		}},
		{"nested directory child", func(tree *vfs.Tree) {
			if err := tree.Dir("/usr/share/doc/gone/sub", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
				t.Fatalf("Dir: %v", err)
			}
			addFile(t, tree, "/usr/share/doc/gone/sub/README", 0o644, packageOrigin)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := mergedTree(t)
			if err := tree.Dir("/usr/share/doc/gone", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
				t.Fatalf("Dir: %v", err)
			}
			tc.build(tree)
			if err := hardening.Apply(tree, enabled()); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if exists(tree, "/usr/share/doc/gone") {
				t.Fatal("an emptied explicit directory was not removed")
			}
		})
	}
}

// An implicit child survives its own emptied state, so its explicit parent stays
// with it: a pass never removes an entry the image never declared.
func TestApply_KeepsAnExplicitDirectoryHoldingOnlyAnImplicitChild(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/app/sub/README", 0o644, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/share/doc/app/sub/README") {
		t.Fatal("documentation below an implicit directory was kept")
	}
	if !exists(tree, "/usr/share/doc/app/sub") || !exists(tree, "/usr/share/doc/app") {
		t.Fatal("a directory holding an implicit child was removed")
	}
}

// A directory survives exactly when something inside it survives, whatever kind of
// child that is.
func TestApply_KeepsADirectoryWithASurvivingChild(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/kept", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/kept/copyright", 0o644, packageOrigin)
	addFile(t, tree, "/usr/share/doc/kept/README", 0o644, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !exists(tree, "/usr/share/doc/kept") || !exists(tree, "/usr/share/doc/kept/copyright") {
		t.Fatal("a directory holding a protected child was removed")
	}
	if exists(tree, "/usr/share/doc/kept/README") {
		t.Fatal("a sibling of a protected child was kept")
	}
}

// A package's documentation directory is often a link to a directory several
// packages share. Removing the link removes the only path to the notice, so the
// directory that holds a notice is kept even though its siblings are stripped.
func TestApply_KeepsADocumentationDirectoryLinkToANotice(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/upstream", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/upstream/copyright", 0o644, packageOrigin)
	addFile(t, tree, "/usr/share/doc/upstream/README", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/app", "upstream", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app", "/usr/share/doc/upstream", "/usr/share/doc/upstream/copyright"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, so the notice is no longer reachable", p)
		}
	}
	if exists(tree, "/usr/share/doc/upstream/README") {
		t.Fatal("a sibling of the notice was kept")
	}
}

// A documentation link may reach its notice through another link. Resolution
// follows the whole chain in one step, so the notice directory is still found.
func TestApply_FollowsALinkChainToANoticeDirectory(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/upstream", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/upstream/copyright", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/alias", "upstream", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app", "alias", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app", "/usr/share/doc/alias", "/usr/share/doc/upstream", "/usr/share/doc/upstream/copyright"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, so the notice is no longer reachable", p)
		}
	}
	if exists(tree, "/usr/share/doc/upstream/README") {
		t.Fatal("a sibling of the notice was kept")
	}
}

// A documentation link that resolves to a file rather than a directory holds no
// notice and is removed.
func TestApply_RemovesADocumentationLinkToAFile(t *testing.T) {
	tree := mergedTree(t)
	addFile(t, tree, "/usr/share/doc/NOTICE", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/app", "NOTICE", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/share/doc/app") {
		t.Fatal("a documentation link resolving to a file was kept")
	}
}

// A retained directory alias keeps every link on its own chain, however deep, so
// no hop between the alias and the notice is removed behind its back.
func TestApply_KeepsEveryLinkOnARetainedAliasChain(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/upstream", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/upstream/copyright", 0o644, packageOrigin)
	for _, link := range []struct{ path, target string }{
		{"/usr/share/doc/alias1", "upstream"},
		{"/usr/share/doc/alias2", "alias1"},
		{"/usr/share/doc/app", "alias2"},
	} {
		if err := tree.Symlink(link.path, link.target, vfs.Attrs{Origin: packageOrigin}); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app", "/usr/share/doc/alias2", "/usr/share/doc/alias1", "/usr/share/doc/upstream/copyright"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, so the notice is no longer reachable", p)
		}
	}
}

// A package documentation directory can be an alias to a shared directory
// outside /usr/share/doc. The copyright notice is physically stored at the
// backing path, so the alias is the only package path to a readable notice and
// must be kept even though the backing path is not under the documentation
// prefix.
func TestApply_KeepsADocumentationAliasToASharedDirectoryOutsideDoc(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/opt/shared/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/opt/shared/app/copyright", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/app", "/opt/shared/app", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Dir("/usr/share/doc/other", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/other/README", 0o644, packageOrigin)
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app", "/opt/shared/app", "/opt/shared/app/copyright"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, so the notice is no longer reachable", p)
		}
	}
	if exists(tree, "/usr/share/doc/other") {
		t.Fatal("a package without a notice was kept")
	}
}

// The backing notice behind a retained alias can itself be a link, often into
// another documentation directory. Stripping the notice's own target would leave
// the retained notice dangling, so the backing notice's chain is followed too.
func TestApply_KeepsTheBackingNoticeLinkChainBehindARetainedAlias(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/opt/shared/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if err := tree.Dir("/usr/share/doc/licenses", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/licenses/LICENSE-3", 0o644, packageOrigin)
	if err := tree.Symlink("/opt/shared/app/copyright", "/usr/share/doc/licenses/LICENSE-3",
		vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app", "/opt/shared/app", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app", "/opt/shared/app", "/opt/shared/app/copyright", "/usr/share/doc/licenses/LICENSE-3"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, leaving the retained notice dangling", p)
		}
	}
}

// The shared directory outside the documentation prefix may itself be reached
// through a link chain: resolution follows the whole chain, so the final backing
// directory holding the notice is the one indexed, and every hop is kept.
func TestApply_KeepsADocumentationAliasChainToASharedDirectoryOutsideDoc(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/opt/shared/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/opt/shared/app/copyright", 0o644, packageOrigin)
	if err := tree.Symlink("/opt/link", "/opt/shared/app", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app", "/opt/link", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app", "/opt/link", "/opt/shared/app", "/opt/shared/app/copyright"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, so the notice is no longer reachable", p)
		}
	}
}

// Notice retention may not silently override another strip pass: a link that both
// keeps a notice reachable and is removed by strip-shells is a conflict, reported
// loudly with the tree left unchanged.
func TestApply_NoticeRetentionConflictingWithAnotherStripPassFails(t *testing.T) {
	tests := []struct {
		name  string
		build func(*testing.T, *vfs.Tree)
		want  string
	}{
		{
			name: "copyright link through a shell",
			build: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
					t.Fatalf("Dir: %v", err)
				}
				addFile(t, tree, "/usr/bin/dash", 0o755, packageOrigin)
				if err := tree.Symlink("/usr/bin/sh", "dash", vfs.Attrs{Origin: packageOrigin}); err != nil {
					t.Fatalf("Symlink: %v", err)
				}
				if err := tree.Symlink("/usr/share/doc/app/copyright", "/usr/bin/sh", vfs.Attrs{Origin: packageOrigin}); err != nil {
					t.Fatalf("Symlink: %v", err)
				}
			},
			want: "hardening.strip-docs: /usr/share/doc/app/copyright: /usr/bin/sh is on a copyright notice path but strip-shells removes it",
		},
		{
			name: "directory alias through a shell",
			build: func(t *testing.T, tree *vfs.Tree) {
				if err := tree.Dir("/usr/share/doc/upstream", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
					t.Fatalf("Dir: %v", err)
				}
				addFile(t, tree, "/usr/share/doc/upstream/copyright", 0o644, packageOrigin)
				if err := tree.Symlink("/usr/bin/ash", "/usr/share/doc/upstream", vfs.Attrs{Origin: packageOrigin}); err != nil {
					t.Fatalf("Symlink: %v", err)
				}
				if err := tree.Symlink("/usr/share/doc/app", "/usr/bin/ash", vfs.Attrs{Origin: packageOrigin}); err != nil {
					t.Fatalf("Symlink: %v", err)
				}
			},
			want: "hardening.strip-docs: /usr/share/doc/app: /usr/bin/ash is on a copyright notice path but strip-shells removes it",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tree := mergedTree(t)
			tc.build(t, tree)
			before := tree.Entries()
			err := hardening.Apply(tree, enabled())
			if err == nil {
				t.Fatal("expected a conflict")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want %q", err, tc.want)
			}
			if !strings.Contains(err.Error(), "disable strip-shells") {
				t.Fatalf("error lacks guidance: %q", err)
			}
			if after := tree.Entries(); len(after) != len(before) {
				t.Fatalf("failed apply changed the tree: %d -> %d entries", len(before), len(after))
			}
		})
	}
}

// A documentation link that leads nowhere protected is still removed, so the pass
// keeps notices rather than every directory link in the image.
func TestApply_RemovesADocumentationDirectoryLinkWithoutANotice(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/upstream", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/upstream/README", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/app", "upstream", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/share/doc/app") {
		t.Fatal("a documentation link without a notice was kept")
	}
}

// A relative notice target is walked as raw components, so a ".." in it is
// applied after the links before it, exactly as Tree.Resolve resolves it. Here
// the climb passes through a directory link that has to survive too.
func TestApply_KeepsARelativeNoticeTargetClimbingThroughALink(t *testing.T) {
	tree := mergedTree(t)
	for _, dir := range []string{"/usr/share/doc/app", "/real"} {
		if err := tree.Dir(dir, vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
			t.Fatalf("Dir %s: %v", dir, err)
		}
	}
	addFile(t, tree, "/real/copyright", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/share/doc/upstream", "/real", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app/copyright", "../upstream/copyright", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	for _, p := range []string{"/usr/share/doc/app/copyright", "/usr/share/doc/upstream", "/real/copyright"} {
		if !exists(tree, p) {
			t.Fatalf("%s was removed, so the notice is no longer reachable", p)
		}
	}
}

// A notice target that climbs above the image root is refused, like Tree.Resolve,
// instead of being clamped to the root by a lexical join.
func TestApply_NoticeTargetClimbingOutOfTheImageRootFails(t *testing.T) {
	tree := mergedTree(t)
	if err := tree.Dir("/usr/share/doc/app", vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
		t.Fatalf("Dir: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/app/copyright", "../../../../../etc/passwd", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	before := tree.Entries()
	err := hardening.Apply(tree, enabled())
	if err == nil {
		t.Fatal("expected a conflict for a notice target escaping the image root")
	}
	if !strings.Contains(err.Error(), "climbs above the image root") {
		t.Fatalf("error = %q, want a root-escape message", err)
	}
	if after := tree.Entries(); len(after) != len(before) {
		t.Fatalf("failed apply changed the tree: %d -> %d entries", len(before), len(after))
	}
}

// A documentation alias that an inventory pass also removes is a conflict, not a
// silent keep: the alias is retained through the same check as every other
// notice path.
func TestApply_NoticeAliasThatIsAlsoAnInventoryTargetConflicts(t *testing.T) {
	tree := vfs.New()
	for _, dir := range []string{"/usr", "/usr/share", "/usr/share/doc", "/usr/share/doc/upstream"} {
		if err := tree.Dir(dir, vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
			t.Fatalf("Dir %s: %v", dir, err)
		}
	}
	addFile(t, tree, "/usr/share/doc/upstream/copyright", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/bin", "/usr/share/doc", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/bash", "upstream", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	before := tree.Entries()
	err := hardening.Apply(tree, enabled())
	if err == nil {
		t.Fatal("expected a conflict")
	}
	if !strings.Contains(err.Error(), "/usr/share/doc/bash is on a copyright notice path but strip-shells removes it") {
		t.Fatalf("error = %q, want a strip-shells conflict", err)
	}
	if !strings.Contains(err.Error(), "disable strip-shells") {
		t.Fatalf("error lacks guidance: %q", err)
	}
	if after := tree.Entries(); len(after) != len(before) {
		t.Fatalf("failed apply changed the tree: %d -> %d entries", len(before), len(after))
	}
}

// An inventory-target alias whose directory holds no notice is still removed,
// so the conflict check above does not turn every alias into a keep.
func TestApply_InventoryTargetAliasWithoutANoticeIsRemoved(t *testing.T) {
	tree := vfs.New()
	for _, dir := range []string{"/usr", "/usr/share", "/usr/share/doc", "/usr/share/doc/upstream"} {
		if err := tree.Dir(dir, vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
			t.Fatalf("Dir %s: %v", dir, err)
		}
	}
	addFile(t, tree, "/usr/share/doc/upstream/README", 0o644, packageOrigin)
	if err := tree.Symlink("/usr/bin", "/usr/share/doc", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := tree.Symlink("/usr/share/doc/bash", "upstream", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if err := hardening.Apply(tree, enabled()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if exists(tree, "/usr/share/doc/bash") {
		t.Fatal("an inventory-target alias without a notice was kept")
	}
}

// The documentation pass must not overwrite the reason an inventory pass
// recorded for the same path, so a declared entry claimed by both is reported
// against the pass that really removes it.
func TestApply_InventoryReasonSurvivesTheDocumentationPass(t *testing.T) {
	declared := vfs.Origin{Path: "filesystem.paths"}
	tree := vfs.New()
	for _, dir := range []string{"/usr", "/usr/share", "/usr/share/doc"} {
		if err := tree.Dir(dir, vfs.Attrs{Mode: 0o755, Origin: packageOrigin}); err != nil {
			t.Fatalf("Dir %s: %v", dir, err)
		}
	}
	if err := tree.Symlink("/usr/bin", "/usr/share/doc", vfs.Attrs{Origin: packageOrigin}); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	addFile(t, tree, "/usr/share/doc/bash", 0o755, declared)
	before := tree.Entries()
	err := hardening.Apply(tree, enabled())
	if err == nil {
		t.Fatal("expected a conflict")
	}
	if !strings.Contains(err.Error(), "hardening.strip-shells: /usr/share/doc/bash is declared in filesystem.paths") {
		t.Fatalf("error = %q, want the strip-shells reason", err)
	}
	if !strings.Contains(err.Error(), "disable strip-shells") {
		t.Fatalf("error lacks guidance: %q", err)
	}
	if after := tree.Entries(); len(after) != len(before) {
		t.Fatalf("failed apply changed the tree: %d -> %d entries", len(before), len(after))
	}
}
