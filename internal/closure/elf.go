package closure

import (
	"debug/elf"
	"errors"
	"fmt"
	"iter"
	"path"
	"slices"
	"strings"

	"github.com/matt-mai/vapor/internal/vfs"
)

// inherited is the RPATH chain an object inherits from the objects that loaded
// it, as a persistent list: extending a chain is one allocation per directory,
// so a chain of any length is carried without copying the directories it
// already holds. The head is the nearest loader's directory, so walking the
// list from the head yields the search path from the nearest loader toward the
// oldest ancestor, which is the order the search walks it.
//
// glibc consults a loader's DT_RPATH for that loader's own dependencies and for
// everything they pull in, so a library is allowed to find its sibling through the
// executable's RPATH. DT_RUNPATH is deliberately not inherited: it applies only to
// the object that carries it.
type inherited struct {
	dir  string
	next *inherited
}

// extendChain returns from extended with own. The directories of own are
// prepended in order, so the head of the result is own's first directory and
// walking the list from the head yields the new chain from the nearest loader
// toward the oldest ancestor.
func extendChain(from *inherited, own []string) *inherited {
	next := from
	for _, o := range slices.Backward(own) {
		next = &inherited{dir: o, next: next}
	}
	return next
}

// equalChains reports whether two chains hold the same directories in the same
// order.
func equalChains(a, b *inherited) bool {
	for a != nil && b != nil {
		if a.dir != b.dir {
			return false
		}
		a, b = a.next, b.next
	}
	return a == nil && b == nil
}

func checkObject(tree *vfs.Tree, t target, p string, data sized, from *inherited) []error {
	file, err := parse(data)
	if err != nil {
		return []error{fmt.Errorf("%s: %w", p, err)}
	}
	if file.Class != t.class {
		return []error{fmt.Errorf("%s: is ELF class %v, but %s needs %v", p, file.Class, t.triplet, t.class)}
	}
	if file.Machine != t.machine {
		return []error{fmt.Errorf("%s: is machine %v, but %s needs %v", p, file.Machine, t.triplet, t.machine)}
	}
	problems := checkDynamic(tree, t, p, file, from)
	failures := make([]error, 0, len(problems))
	for _, problem := range problems {
		failures = append(failures, fmt.Errorf("%s: %w", p, problem))
	}
	return failures
}

// checkDynamic verifies the interpreter and every DT_NEEDED entry of an object
// that already matched the platform. A problem that ends the check still returns
// the problems found before it.
func checkDynamic(tree *vfs.Tree, t target, p string, file *elf.File, from *inherited) []error {
	interpreter, err := interpreterOf(file)
	if err != nil {
		return []error{err}
	}
	var failures []error
	if interpreter != "" {
		resolved, ok := resolveNeeded(tree, interpreter, nil)
		if !ok {
			failures = append(failures, fmt.Errorf("interpreter %s is missing", interpreter))
		} else if loadErr := checkLoadable(tree, t, resolved, true); loadErr != nil {
			failures = append(failures, fmt.Errorf("interpreter %s: %w", interpreter, loadErr))
		}
	}
	if !hasDynamicSection(file) {
		return append(failures, errors.New(
			"has PT_DYNAMIC but no dynamic section describing it, so its libraries cannot be verified"))
	}
	needed, err := importedLibraries(file)
	if err != nil {
		return append(failures, err)
	}
	dirs, err := searchDirs(file, t, path.Dir(p), from)
	if err != nil {
		return append(failures, err)
	}
	for _, name := range needed {
		resolved, found, loadErr := dependency(tree, t, name, dirs)
		if !found {
			failures = append(failures, fmt.Errorf("needs %s, which is not in the image", name))
		} else if loadErr != nil {
			failures = append(failures, fmt.Errorf("needs %s (%s): %w", name, resolved, loadErr))
		}
	}
	return failures
}

// dependency resolves one DT_NEEDED name through a search path and reports whether
// the object it names can be loaded. Every chain judges a dependency this way, so a
// file that merely exists is not accepted where the loader would refuse it.
func dependency(tree *vfs.Tree, t target, name string, dirs []string) (string, bool, error) {
	resolved, ok := resolveNeeded(tree, name, dirs)
	if !ok {
		return "", false, nil
	}
	return resolved, true, checkLoadable(tree, t, resolved, false)
}

// hasDynamicSection reports whether an object's dynamic segment can be read
// through the section debug/elf reads it from. The loader runs the PT_DYNAMIC
// segment, while debug/elf reads the SHT_DYNAMIC section, so the section must
// describe that segment — a section anywhere else in the file would let the
// check read different entries than the runtime uses. A segment without the
// section it describes cannot be verified at all.
func hasDynamicSection(file *elf.File) bool {
	found, err := guard(func() (bool, error) {
		prog := dynamicSegment(file)
		if prog == nil {
			return true, nil
		}
		section := file.SectionByType(elf.SHT_DYNAMIC)
		return section != nil && sectionDescribesSegment(section, prog), nil
	})
	return err == nil && found
}

// dynamicSegment returns the object's PT_DYNAMIC segment, which is what the
// loader reads, or nil when the object has none.
func dynamicSegment(file *elf.File) *elf.Prog {
	for _, prog := range file.Progs {
		if prog.Type == elf.PT_DYNAMIC {
			return prog
		}
	}
	return nil
}

// sectionDescribesSegment reports whether the section's file range holds the
// segment's file range entry-aligned. debug/elf reads the section starting at
// its own offset, so only a section that starts where the segment starts and
// reaches at least as far reads the same dynamic entries the loader runs.
func sectionDescribesSegment(section *elf.Section, prog *elf.Prog) bool {
	return section.Offset == prog.Off && section.Size >= prog.Filesz
}

// runtimeDynamicEntries returns the dynamic entries the loader runs: the file
// range the PT_DYNAMIC segment maps, read through the SHT_DYNAMIC section that
// describes it. The section may reach past the segment, and debug/elf walks the
// whole section rather than stopping at DT_NULL, so the runtime range is cut
// here and the caller stops at the first null entry, like the loader.
func runtimeDynamicEntries(file *elf.File, dynamic *elf.Section) ([]byte, error) {
	prog := dynamicSegment(file)
	if prog == nil {
		return nil, nil
	}
	if !sectionDescribesSegment(dynamic, prog) {
		return nil, errors.New("dynamic section does not describe the PT_DYNAMIC segment")
	}
	entries, err := dynamic.Data()
	if err != nil {
		return nil, err
	}
	entrySize := 8
	if file.Class == elf.ELFCLASS64 {
		entrySize = 16
	}
	limit := min(uint64(len(entries)), prog.Filesz)
	limit &^= uint64(entrySize - 1)
	return entries[:limit], nil
}

// importedLibraries reads the DT_NEEDED names of the runtime dynamic entries
// through guard. file.ImportedLibraries walks the whole linked section — entries
// past the segment and past DT_NULL included — so the names are read here from
// the entries the loader runs, through the string table the dynamic section
// links to, whose base checkLinkedStrtab has already matched to the runtime
// table. The section walk behind this read is as unhardened as the rest of
// debug/elf, hence the guard.
func importedLibraries(file *elf.File) ([]string, error) {
	return guard(func() ([]string, error) {
		dynamic := file.SectionByType(elf.SHT_DYNAMIC)
		if dynamic == nil {
			return nil, nil
		}
		entries, err := runtimeDynamicEntries(file, dynamic)
		if err != nil {
			return nil, fmt.Errorf("read DT_NEEDED: %w", err)
		}
		if entries == nil {
			return nil, nil
		}
		str, err := linkedStrtabData(file, dynamic)
		if err != nil {
			return nil, fmt.Errorf("read DT_NEEDED: %w", err)
		}
		return neededNames(file, entries, str), nil
	})
}

// linkedStrtabData returns the data of the string table the dynamic section
// links to.
func linkedStrtabData(file *elf.File, dynamic *elf.Section) ([]byte, error) {
	if dynamic.Link == 0 || int(dynamic.Link) >= len(file.Sections) {
		return nil, errors.New("dynamic section links no string table")
	}
	return file.Sections[dynamic.Link].Data()
}

// neededNames reads the DT_NEEDED names out of the runtime dynamic entries,
// stopping at the first DT_NULL entry like the loader, and resolves each offset
// against the given string table.
func neededNames(file *elf.File, entries, str []byte) []string {
	entrySize := 8
	if file.Class == elf.ELFCLASS64 {
		entrySize = 16
	}
	var names []string
	for off := 0; off+entrySize <= len(entries); off += entrySize {
		tag, value := dynEntry(file.ByteOrder, file.Class, entries[off:])
		if tag == uint64(elf.DT_NULL) {
			break
		}
		if tag != uint64(elf.DT_NEEDED) {
			continue
		}
		if name, ok := stringAt(str, value); ok {
			names = append(names, name)
		}
	}
	return names
}

// parse reports a panic from debug/elf as a failure, because that package is not
// hardened against hostile input and package bytes are still untrusted content.
// The complete header tables and the metadata expansion are bounded before and
// after the parse, because a claim debug/elf believes and then allocates cannot
// be recovered from.
func parse(data sized) (file *elf.File, err error) {
	return guard(func() (*elf.File, error) {
		if limitErr := checkNameTableExpansion(data); limitErr != nil {
			return nil, fmt.Errorf("unparsable ELF content: %w", limitErr)
		}
		if limitErr := checkHeaderTables(data); limitErr != nil {
			return nil, fmt.Errorf("unparsable ELF content: %w", limitErr)
		}
		parsed, parseErr := elf.NewFile(data)
		if parseErr != nil {
			return nil, fmt.Errorf("unparsable ELF content: %w", parseErr)
		}
		if limitErr := checkDynamicExpansion(data, parsed); limitErr != nil {
			return nil, fmt.Errorf("unparsable ELF content: %w", limitErr)
		}
		return parsed, nil
	})
}

// guard runs one debug/elf operation and reports a panic as a failure.
//
// Every read of an ELF structure goes through it, not just the initial parse:
// debug/elf is not hardened against hostile input, and a package archive is still
// untrusted content, so a future stdlib panic must become a reported failure rather
// than a crash that takes the build down with no diagnosis.
func guard[T any](operation func() (T, error)) (result T, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			var zero T
			result, err = zero, fmt.Errorf("unparsable ELF content: %v", recovered)
		}
	}()
	return operation()
}

// interpMaxLen is PATH_MAX: the kernel refuses a PT_INTERP segment larger than
// this, so a longer segment is not an interpreter Linux will execute.
const interpMaxLen = 4096

// interpreterOf reads the PT_INTERP segment the way the kernel does. Truncating
// at a read cap and trimming NULs instead would accept a segment the kernel
// rejects with ENOEXEC.
func interpreterOf(file *elf.File) (string, error) {
	return guard(func() (string, error) {
		for _, prog := range file.Progs {
			if prog.Type != elf.PT_INTERP {
				continue
			}
			return interpSegment(prog)
		}
		return "", nil
	})
}

// interpSegment reads one PT_INTERP segment the way the kernel does: exactly
// p_filesz bytes, and only a segment that ends in NUL names an interpreter
// execve will open.
func interpSegment(prog *elf.Prog) (string, error) {
	if prog.Filesz < 2 || prog.Filesz > interpMaxLen {
		return "", fmt.Errorf("PT_INTERP segment of %d bytes is not one the kernel accepts", prog.Filesz)
	}
	data := make([]byte, prog.Filesz)
	if _, err := prog.ReadAt(data, 0); err != nil {
		return "", fmt.Errorf("read PT_INTERP: %w", err)
	}
	if data[len(data)-1] != 0 {
		return "", errors.New("PT_INTERP segment is not NUL-terminated")
	}
	interpreter := strings.TrimRight(string(data), "\x00")
	if interpreter == "" {
		return "", errors.New("PT_INTERP segment names an empty interpreter")
	}
	return interpreter, nil
}

// searchDirs returns the directories a name-only dependency is looked up in,
// which is glibc's order with the runtime-only sources left out: the requesting
// object's own DT_RPATH first, then the inherited chain from the nearest loader
// toward the oldest ancestor.
//
// DT_RUNPATH takes precedence over DT_RPATH when the tag is present, even when it
// holds no usable directory: glibc checks for the tag, not for a non-empty list.
// A RUNPATH of ":" therefore disables RPATH rather than falling back to it, and
// because a RUNPATH also stops the object from inheriting a loader's RPATH, an
// object that carries one searches only its own directories.
//
// Directories are returned unnormalized. Cleaning them here would resolve ".."
// lexically, so "/opt/link/../lib" would become "/opt/lib" even when "/opt/link"
// is a symlink and the loader would reach somewhere else entirely. Resolution
// happens against the tree, where symlinks are known.
func searchDirs(file *elf.File, t target, objectDir string, from *inherited) ([]string, error) {
	runpath, present, err := dynamicPaths(file, elf.DT_RUNPATH)
	if err != nil {
		return nil, err
	}
	dirs := runpath
	if present {
		// A RUNPATH stops the object from inheriting a loader's RPATH, so the
		// chain is not searched at all.
		from = nil
	} else {
		rpath, _, rpathErr := dynamicPaths(file, elf.DT_RPATH)
		if rpathErr != nil {
			return nil, rpathErr
		}
		dirs = rpath
	}
	// The inherited chain is handed over unflattened: expandDirs charges each
	// directory as it walks the chain, so a chain too long for the budget is
	// refused before its tail is copied into the search path.
	expanded, err := expandDirs(dirs, from, objectDir)
	if err != nil {
		return nil, err
	}
	return append(expanded, "/lib/"+t.triplet, "/usr/lib/"+t.triplet, "/lib", "/usr/lib"), nil
}

// allDirs yields an object's own directories followed by the inherited chain
// in search order, so one loop can charge both as they are reached.
func allDirs(dirs []string, from *inherited) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, dir := range dirs {
			if !yield(dir) {
				return
			}
		}
		for c := from; c != nil; c = c.next {
			if !yield(c.dir) {
				return
			}
		}
	}
}

// expandDirs substitutes $ORIGIN and drops a directory that still holds a token,
// because $LIB and $PLATFORM are not resolved. The expanded length of all
// directories together is capped at the metadata size limit, and the cap is
// applied before substituting: a path of repeated $ORIGIN tokens would
// otherwise materialize the object directory once per token before any limit
// could be checked. Each directory is charged as it is reached and output is
// grown only for directories that passed the charge, so neither the inherited
// chain nor the result is allocated ahead of the budget.
func expandDirs(dirs []string, from *inherited, objectDir string) ([]string, error) {
	var expanded []string
	total := 0
	for dir := range allDirs(dirs, from) {
		tokens := strings.Count(dir, "${ORIGIN}") + strings.Count(dir, "$ORIGIN")
		growth := tokens * len(objectDir)
		if tokens > 0 && strings.Contains(objectDir, "$") {
			// An object directory that itself holds "$" leaves one in every
			// directory substituted with it, so those are dropped below whatever
			// they expand to; they are dropped without the copy.
			growth = 0
		}
		total += len(dir) + growth
		if total > maxMetadataSize {
			return nil, errSearchPathLimit
		}
		if growth == 0 && tokens > 0 {
			continue
		}
		dir = strings.ReplaceAll(dir, "${ORIGIN}", objectDir)
		dir = strings.ReplaceAll(dir, "$ORIGIN", objectDir)
		if strings.Contains(dir, "$") {
			continue
		}
		expanded = append(expanded, dir)
	}
	return expanded, nil
}

// dynamicPaths returns the entries of one dynamic tag and whether the tag is
// present at all, which is not the same as holding a usable directory.
func dynamicPaths(file *elf.File, tag elf.DynTag) ([]string, bool, error) {
	type paths struct {
		dirs    []string
		present bool
	}
	read, err := guard(func() (paths, error) {
		values, valueErr := file.DynString(tag)
		if valueErr != nil {
			return paths{}, fmt.Errorf("read %v: %w", tag, valueErr)
		}
		var found paths
		for _, value := range values {
			for dir := range strings.SplitSeq(value, ":") {
				if dir != "" {
					found.dirs = append(found.dirs, dir)
				}
			}
		}
		found.present = len(values) > 0
		return found, nil
	})
	if err != nil {
		return nil, false, err
	}
	return read.dirs, read.present, nil
}

// resolveNeeded returns the tree path a dependency name resolves to. Lookups go
// through ResolveExisting, not the creation-oriented resolver: the loader walks
// every component and fails with ENOENT on a missing one, so "/opt/gone/../lib"
// finds nothing even though the ".." would erase the missing component lexically.
func resolveNeeded(tree *vfs.Tree, name string, dirs []string) (string, bool) {
	if strings.Contains(name, "/") {
		resolved, err := tree.ResolveExisting(name)
		if err != nil {
			return "", false
		}
		entry, ok := tree.Lookup(resolved)
		return resolved, ok && entry.Kind == vfs.File
	}
	for _, dir := range dirs {
		// The candidate is resolved as written, not joined: path.Join normalizes
		// ".." lexically, which disagrees with the loader once a component is a
		// symlink. ResolveExisting expands symlinks as it walks, so ".." then
		// refers to the directory the link actually reaches.
		candidate := strings.TrimSuffix(dir, "/") + "/" + name
		resolved, err := tree.ResolveExisting(candidate)
		if err != nil {
			continue
		}
		if entry, ok := tree.Lookup(resolved); ok && entry.Kind == vfs.File {
			return resolved, true
		}
	}
	return "", false
}

func checkLoadable(tree *vfs.Tree, t target, p string, interpreter bool) error {
	data, err := tree.OpenFile(p)
	if err != nil {
		return errors.New("cannot read ELF object")
	}
	file, err := parse(data)
	if err != nil {
		return err
	}
	if file.Class != t.class || file.Machine != t.machine || file.Data != elf.ELFDATA2LSB {
		return fmt.Errorf("ELF object does not match %s", t.triplet)
	}
	if file.Type != elf.ET_DYN && (!interpreter || file.Type != elf.ET_EXEC) {
		return fmt.Errorf("ELF type %s is not loadable here", file.Type)
	}
	if segmentErr := checkLoadSegments(file, data.Size()); segmentErr != nil {
		return segmentErr
	}
	if interpreter {
		// execve opens the interpreter for execution, so a loader installed
		// without an execute bit passes this check yet fails at process startup.
		entry, ok := tree.Lookup(p)
		if !ok || entry.Mode&0o111 == 0 {
			return errors.New("program interpreter is not executable")
		}
		return nil
	}
	return checkSharedObject(file)
}

func checkLoadSegments(file *elf.File, length int64) error {
	if length < 0 {
		return errors.New("ELF object has an invalid file length")
	}
	size := uint64(length)
	loaded := false
	for _, segment := range file.Progs {
		if segment.Type != elf.PT_LOAD {
			continue
		}
		if segment.Off > size || segment.Filesz > size-segment.Off || segment.Filesz > segment.Memsz {
			return errors.New("ELF object has an invalid load segment")
		}
		loaded = loaded || segment.Filesz > 0
	}
	if !loaded {
		return errors.New("ELF object has no file-backed load segment")
	}
	return nil
}

func checkSharedObject(file *elf.File) error {
	if !slices.ContainsFunc(file.Progs, func(segment *elf.Prog) bool { return segment.Type == elf.PT_DYNAMIC }) {
		return errors.New("ELF library has no dynamic segment")
	}
	flags, err := guard(func() ([]uint64, error) { return file.DynValue(elf.DT_FLAGS_1) })
	if err != nil {
		return fmt.Errorf("read ELF dynamic flags: %w", err)
	}
	for _, flag := range flags {
		if flag&uint64(elf.DF_1_PIE) != 0 {
			return errors.New("ELF executable cannot be loaded as a library")
		}
	}
	return nil
}
