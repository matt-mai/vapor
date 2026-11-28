package vfs

import (
	"errors"
	"fmt"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Resolve follows every symlink in p and returns the resulting path. Resolution
// never leaves the tree, so an absolute target is root-relative and a relative
// target is resolved against the link's parent. Missing components are kept
// literally, which lets a caller resolve a path it is about to create; a
// component that exists as a regular file is an error once anything follows it.
func (t *Tree) Resolve(p string) (string, error) {
	if err := validatePath(p, true); err != nil {
		return "", err
	}
	return t.resolve(p)
}

// ResolveUnclean follows p like Resolve but accepts a path that is not clean, so a
// caller holding one from outside the image — a loader search directory, for
// example — gets the meaning the filesystem would give it. Cleaning such a path
// first would change that meaning: "/opt/link/../lib" reaches "/real/lib" when
// "/opt/link" is a symlink, not "/opt/lib".
//
// The result is always clean, and a path that climbs above the root is refused
// rather than clamped.
func (t *Tree) ResolveUnclean(p string) (string, error) {
	if err := validateUncleanPath(p); err != nil {
		return "", err
	}
	return t.resolveWith(p, false)
}

// ResolveExisting follows p like ResolveUnclean but requires every component to
// exist, which is what a lookup in the image does: the kernel walks each component
// and fails with ENOENT on the first one that is missing, so a later ".." cannot
// erase a missing component the way it can in ResolveUnclean. Loader lookups use
// this, because a search directory the loader cannot walk finds nothing.
func (t *Tree) ResolveExisting(p string) (string, error) {
	if err := validateUncleanPath(p); err != nil {
		return "", err
	}
	return t.resolveWith(p, true)
}

func (t *Tree) resolve(p string) (string, error) {
	return t.resolveWith(p, false)
}

func (t *Tree) resolveWith(p string, requireExisting bool) (string, error) {
	r := &resolver{tree: t, active: make(map[string]bool), budget: 8*len(t.entries) + 64,
		requireExisting: requireExisting}
	stack, err := r.walk(nil, strings.Split(strings.TrimPrefix(p, "/"), "/"), p)
	if err != nil {
		return "", err
	}
	return joinPath(stack), nil
}

// validateUncleanPath is validatePath without the cleanliness requirement. The
// resolver handles "." and ".." itself, so only the properties it cannot recover
// from are checked here.
func validateUncleanPath(value string) error {
	if value == "" || !path.IsAbs(value) || strings.Contains(value, "\\") ||
		strings.ContainsFunc(value, unicode.IsControl) || !utf8.ValidString(value) {
		return fmt.Errorf("vfs path %q is not an absolute POSIX path", value)
	}
	return nil
}

// maxSymlinkHops is the number of symlinks one lookup may follow, matching the
// kernel's per-lookup limit: Linux refuses a path with ELOOP after 40 followed
// links, so a longer finite chain is a runtime failure, not a resolution.
const maxSymlinkHops = 40

// resolver expands links component by component. budget bounds total work so a
// pathological target cannot expand exponentially; active detects cycles; links
// counts followed symlinks against the kernel's per-lookup hop limit.
type resolver struct {
	tree   *Tree
	active map[string]bool
	budget int
	links  int
	// requireExisting reports a missing component as an error instead of keeping
	// it literally, matching the ENOENT a lookup in the image gets.
	requireExisting bool
}

func (r *resolver) walk(stack, parts []string, origin string) ([]string, error) {
	for i, part := range parts {
		if part == "" || part == "." {
			if err := r.checkDot(stack, part, i == len(parts)-1, origin); err != nil {
				return nil, err
			}
			continue
		}
		r.budget--
		if r.budget < 0 {
			return nil, fmt.Errorf("vfs path %q exceeds the symlink expansion limit", origin)
		}
		next, err := r.step(stack, part, origin)
		if err != nil {
			return nil, err
		}
		stack = next
	}
	return stack, nil
}

// checkDot applies the kernel's rule for "." and a trailing separator: both resolve
// against the path so far and are refused after a regular file (ENOTDIR). A collapsed
// separator mid-path needs no check of its own, because the step that consumes the
// next component already requires the directory.
func (r *resolver) checkDot(stack []string, part string, last bool, origin string) error {
	if part == "." || last {
		return r.requireDirectory(stack, origin)
	}
	return nil
}

// step consumes one component, expanding it when it names a symlink. The walk has to
// be in a directory before it uses a component, and that includes "..", which the
// kernel refuses to take from a regular file.
func (r *resolver) step(stack []string, part, origin string) ([]string, error) {
	if err := r.requireDirectory(stack, origin); err != nil {
		return nil, err
	}
	if part == ".." {
		if len(stack) == 0 {
			return nil, fmt.Errorf("vfs path %q escapes the image root", origin)
		}
		return stack[:len(stack)-1], nil
	}
	next := append(append([]string{}, stack...), part)
	candidate := joinPath(next)
	entry, exists := r.tree.entries[candidate]
	if !exists {
		if r.requireExisting {
			return nil, fmt.Errorf("vfs path %q has no component %q", origin, candidate)
		}
		return next, nil
	}
	if entry.node.kind != Symlink {
		return next, nil
	}
	return r.expand(stack, candidate, entry.node.target)
}

// expand resolves one link's target. An absolute target restarts at the root.
// Each expansion is one hop against the kernel's per-lookup limit: a chain that
// resolves here but would fail with ELOOP at runtime is refused.
func (r *resolver) expand(stack []string, link, target string) ([]string, error) {
	if r.active[link] {
		return nil, fmt.Errorf("vfs symlink cycle at %q", link)
	}
	r.links++
	if r.links > maxSymlinkHops {
		return nil, fmt.Errorf("vfs path %q follows more than %d symlinks in one lookup", link, maxSymlinkHops)
	}
	r.active[link] = true
	defer delete(r.active, link)
	if path.IsAbs(target) {
		stack = nil
	}
	return r.walk(stack, strings.Split(target, "/"), link)
}

func (r *resolver) requireDirectory(stack []string, origin string) error {
	if len(stack) == 0 {
		return nil
	}
	entry, exists := r.tree.entries[joinPath(stack)]
	if exists && entry.node.kind != Dir {
		return fmt.Errorf("vfs path %q passes through non-directory %q", origin, joinPath(stack))
	}
	return nil
}

func joinPath(stack []string) string {
	if len(stack) == 0 {
		return "/"
	}
	return "/" + strings.Join(stack, "/")
}

// resolveParent validates that every ancestor of p is a directory and that no
// ancestor is a symlink, so a declared path is stored where it was declared.
func (t *Tree) resolveParent(p string) error {
	parent := path.Dir(p)
	if parent == "/" {
		return nil
	}
	resolved, err := t.Resolve(parent)
	if err != nil {
		return fmt.Errorf("vfs path %q: %w", p, err)
	}
	if resolved != parent {
		return fmt.Errorf("vfs path %q has a symlink ancestor resolving to %q", p, resolved)
	}
	return nil
}

// validateTarget requires a clean POSIX link target. Relative targets may use
// ".."; confinement is enforced during resolution, not here.
func validateTarget(target string) error {
	if target == "" || !utf8.ValidString(target) || strings.ContainsRune(target, 0) ||
		strings.Contains(target, "\\") || strings.ContainsFunc(target, unicode.IsControl) ||
		path.Clean(target) != target {
		return errors.New("target must be a clean POSIX path without control characters or backslashes")
	}
	return nil
}
