package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/matt-mai/vapor/internal/cache"
	"github.com/matt-mai/vapor/internal/locking"
	"github.com/matt-mai/vapor/internal/schema/lock"
	"github.com/matt-mai/vapor/internal/ui"
)

type cacheOptions struct {
	cacheDir string
	output   string
	apply    bool
	minAge   time.Duration
}

func newCacheCommand() *cobra.Command {
	options := &cacheOptions{}
	command := &cobra.Command{
		Use:   "cache",
		Short: "Report and collect the verified input cache",
	}
	command.PersistentFlags().StringVar(&options.cacheDir, "cache-dir", "", "verified input cache directory")
	command.AddCommand(newCacheGCCommand(options))
	command.AddCommand(newCacheCleanCommand(options))
	command.AddCommand(newCacheBundleCommand(options))
	command.AddCommand(newCacheUnbundleCommand(options))
	return command
}

func newCacheBundleCommand(options *cacheOptions) *cobra.Command {
	command := &cobra.Command{
		Use:   "bundle <lock>",
		Short: "Write the inputs one lock references to a file",
		Long: `Write the inputs one lock references to a file.

Only the blobs that lock references are written, so the file can move a locked build to
another machine. There, extracting it into the cache with "cache unbundle" lets the
build run offline.  Nothing a bundle carries is trusted on arrival: every blob is
checked against its own digest.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return options.bundle(cmd.OutOrStdout(), args[0])
		},
	}
	command.Flags().StringVar(&options.output, "output", "", "bundle file to write")
	return command
}

func newCacheUnbundleCommand(options *cacheOptions) *cobra.Command {
	command := &cobra.Command{
		Use:   "unbundle <bundle>",
		Short: "Add the inputs of a bundle to the cache",
		Long: `Add the inputs of a bundle to the cache.

Every blob is checked against its own digest before it is stored, so a bundle cannot
introduce content the lock does not name. The build that follows reads only the cache
and stays offline.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return options.unbundle(cmd.Context(), cmd.OutOrStdout(), args[0])
		},
	}
	return command
}

func (options *cacheOptions) bundle(out io.Writer, lockPath string) error {
	if options.output == "" {
		return fmt.Errorf("%w: --output is required", errOperation)
	}
	dir, err := options.resolveDir()
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	store, err := cache.New(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	// A sweep must not remove a source between verification and open, so the export
	// holds the shared guard for as long as it reads the cache.
	release, err := store.LockGC(false)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	defer release()
	loaded, err := lock.LoadLockfile(lockPath)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	output := resolveBundleOutput(options.output)
	root, base, err := pinBundleDir(output)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	defer func() { _ = root.Close() }()
	if aliasErr := refuseOutputInputs(root, base, output, lockPath, loaded, store); aliasErr != nil {
		return fmt.Errorf("%w: %v", errOperation, aliasErr)
	}
	if err := publishBundle(out, loaded, store, root, base, output); err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	return nil
}

// pinBundleDir opens the output's parent directory as a pinned root and refuses when
// the open did not land on the directory the path named when it was checked. The alias
// check, the temporary file, the rename and the cleanup then all act through the same
// pinned directory, so a parent swapped underneath the export can neither redirect the
// publication nor strand the temporary file.
func pinBundleDir(output string) (*os.Root, string, error) {
	parent, base := filepath.Dir(output), filepath.Base(output)
	checked, err := os.Stat(parent)
	if err != nil {
		return nil, "", fmt.Errorf("stat bundle output directory: %w", err)
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, "", fmt.Errorf("pin bundle output directory: %w", err)
	}
	pinned, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, "", fmt.Errorf("stat pinned bundle output directory: %w", err)
	}
	if !os.SameFile(pinned, checked) {
		_ = root.Close()
		return nil, "", fmt.Errorf("output directory %q changed while pinning; refusing to bundle", parent)
	}
	return root, base, nil
}

// resolveBundleOutput resolves the bundle destination once, so the input check, the
// temporary file, the rename and the cleanup all act on the same path instead of each
// resolving it independently. Only the parent directory's symlinks are evaluated: a
// link at the destination is an entry the rename replaces, not a location it follows.
func resolveBundleOutput(output string) string {
	parent, base := filepath.Split(output)
	if parent == "" {
		parent = "."
	}
	absolute, err := filepath.Abs(parent)
	if err != nil {
		return filepath.Clean(output)
	}
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		absolute = resolved
	}
	return filepath.Join(absolute, base)
}

// publishBundle writes the archive to a temporary file inside root and renames it onto
// base only when every blob verifies, so a failure publishes no archive and leaves no
// temporary file behind. root is the pinned output directory and base the destination
// name within it, so the create, the rename and the cleanup all land in the directory
// the alias check saw, even if the path that named it has since been swapped.
func publishBundle(out io.Writer, loaded *lock.Lockfile, store locking.BlobStore,
	root *os.Root, base, output string) (err error) {
	tempName, file, err := createBundleTemp(root)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if published {
			return
		}
		if removeErr := root.Remove(tempName); removeErr != nil && !errors.Is(removeErr, fs.ErrNotExist) {
			err = errors.Join(err, fmt.Errorf("remove temporary bundle file: %w", removeErr))
		}
	}()
	count, bytes, bundleErr := locking.Bundle(loaded, store, file)
	closeErr := file.Close()
	if bundleErr != nil {
		return bundleErr
	}
	if closeErr != nil {
		return closeErr
	}
	if renameErr := root.Rename(tempName, base); renameErr != nil {
		return renameErr
	}
	published = true
	_, writeErr := fmt.Fprintf(out, "wrote %s (%s) to %s\n", plural(count, "blob"), ui.HumanBytes(bytes), output)
	return writeErr
}

// createBundleTemp creates a fresh 0600 temporary file inside the pinned root. The
// name is relative to the root, so the file is created in the pinned directory even
// when the path that named it has since been swapped.
func createBundleTemp(root *os.Root) (string, *os.File, error) {
	for range 10000 {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", nil, fmt.Errorf("generate bundle temporary name: %w", err)
		}
		name := ".vapor-bundle-" + hex.EncodeToString(random[:])
		file, err := root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		return name, file, nil
	}
	return "", nil, errors.New("bundle temporary file name space exhausted")
}

// refuseOutputInputs stops a bundle from replacing an input it is made from. The lock,
// every cached blob the lock references, and the cache's own GC guard are inputs here:
// the rename that publishes the bundle would leave a tar archive where the next build
// expects one, and overwriting the guard would leave this export flocked on the old
// inode while a sweep locks the new one, so the destination may not name any of them.
func refuseOutputInputs(root *os.Root, base, output, lockPath string, loaded *lock.Lockfile, store *cache.Cache) error {
	if alias, err := outputAliases(root, base, output, lockPath); err != nil {
		return err
	} else if alias {
		return fmt.Errorf("--output %s is the lockfile being bundled; choose another path", output)
	}
	if alias, err := outputAliases(root, base, output, store.GuardPath()); err != nil {
		return err
	} else if alias {
		return fmt.Errorf("--output %s is the cache GC guard; choose another path", output)
	}
	blobs, err := locking.Blobs(loaded)
	if err != nil {
		return err
	}
	for i := range blobs {
		blobPath, err := store.BlobPath(blobs[i].Digest)
		if err != nil {
			// Not a digest the cache could ever store; bundling refuses the blob itself.
			continue
		}
		if alias, err := outputAliases(root, base, output, blobPath); err != nil {
			return err
		} else if alias {
			return fmt.Errorf("--output %s is cached blob %s being bundled; choose another path", output, blobs[i].Digest)
		}
	}
	return nil
}

// openBundleFile opens a bundle without blocking on a non-regular file:
// O_NONBLOCK makes a FIFO's open return at once, and the type is checked on the
// open handle before the archive is read.
func openBundleFile(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("bundle is not a regular file")
	}
	return file, nil
}

// outputAliases reports whether the destination names the same file as input, by
// resolved path or, when both exist, by file identity so a hard link cannot slip past
// the path check. The destination is stat'ed through root, the pinned output
// directory, so the identity is checked in the same directory the rename publishes into.
func outputAliases(root *os.Root, base, output, input string) (bool, error) {
	if resolveBundleOutput(input) == output {
		return true, nil
	}
	outputInfo, err := root.Stat(base)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	inputInfo, err := os.Stat(input)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return os.SameFile(outputInfo, inputInfo), nil
}

func (options *cacheOptions) unbundle(ctx context.Context, out io.Writer, bundlePath string) error {
	dir, err := options.resolveDir()
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	store, err := cache.New(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	// A sweep must not remove a blob an import has already counted as present, so the
	// import holds the shared guard for as long as it writes the cache.
	release, err := store.LockGC(false)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	defer release()
	file, err := openBundleFile(bundlePath)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	defer func() { _ = file.Close() }()
	added, present, unbundleErr := locking.Unbundle(ctx, store, file)
	if unbundleErr != nil {
		return fmt.Errorf("%w: %v", errOperation, unbundleErr)
	}
	_, writeErr := fmt.Fprintf(out, "added %s to %s, %s already present\n",
		plural(added, "blob"), dir, plural(present, "blob"))
	return writeErr
}

func newCacheGCCommand(options *cacheOptions) *cobra.Command {
	command := &cobra.Command{
		Use:   "gc [lock...]",
		Short: "Remove cached inputs that no lock references",
		Long: `Remove cached inputs that no lock references.

Without a lock argument every *.lock.yaml below the working directory is kept. Nothing
is deleted unless --apply is given, and nothing written in the last hour is touched.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return options.gc(cmd.OutOrStdout(), args)
		},
	}
	command.Flags().BoolVar(&options.apply, "apply", false, "delete the reported blobs")
	command.Flags().DurationVar(&options.minAge, "min-age", time.Hour, "protect blobs and cache writes newer than this")
	return command
}

func newCacheCleanCommand(options *cacheOptions) *cobra.Command {
	command := &cobra.Command{
		Use:   "clean",
		Short: "Remove every cached input",
		Long: `Remove every cached input.

With --apply, this deletes even inputs referenced by locks. Build cannot fetch
missing inputs. Restore the cache from a backup or run vaporize lock again.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return options.clean(cmd.OutOrStdout())
		},
	}
	command.Flags().BoolVar(&options.apply, "apply", false, "delete the cached inputs")
	return command
}

func (options *cacheOptions) gc(out io.Writer, args []string) error {
	dir, err := options.resolveDir()
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	store, err := cache.New(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	release, err := store.LockGC(true)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	defer release()
	paths, err := collectLockPaths(args)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	keep, absent, err := markedSet(paths, store)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	stats, err := store.GC(keep, cache.GCOptions{MinAge: options.minAge, Apply: options.apply})
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	if err := reportGC(out, len(paths), absent, stats, options.apply); err != nil {
		return err
	}
	if stats.Removed != 0 && !options.apply {
		if _, err := fmt.Fprintln(out, "nothing was deleted; repeat with --apply"); err != nil {
			return err
		}
	}
	return nil
}

func (options *cacheOptions) clean(out io.Writer) error {
	dir, err := options.resolveDir()
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	store, err := cache.New(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	if !options.apply {
		_, writeErr := fmt.Fprintf(out, "would delete every cached input in %s; repeat with --apply\n", dir)
		return writeErr
	}
	release, err := store.LockGC(true)
	if err != nil {
		return fmt.Errorf("%w: %v", errOperation, err)
	}
	defer release()
	if cleanErr := store.Clean(); cleanErr != nil {
		return fmt.Errorf("%w: %v", errOperation, cleanErr)
	}
	_, writeErr := fmt.Fprintf(out, "deleted every cached input in %s\n", dir)
	return writeErr
}

// markedSet is the digests every named lock references, and how many references the
// cache does not hold.
func markedSet(paths []string, store *cache.Cache) (map[string]struct{}, int, error) {
	keep := make(map[string]struct{})
	absent := 0
	for _, path := range paths {
		marked, missing, err := markedBlobs(path, store)
		if err != nil {
			return nil, 0, err
		}
		for digest := range marked {
			keep[digest] = struct{}{}
		}
		absent += missing
	}
	return keep, absent, nil
}

func (options *cacheOptions) resolveDir() (string, error) {
	if options.cacheDir != "" {
		return options.cacheDir, nil
	}
	return defaultCacheDir()
}

// collectLockPaths names the locks whose inputs survive. With no argument it takes every
// lock below the working directory, because the cache is shared by every project.
func collectLockPaths(args []string) ([]string, error) {
	if len(args) != 0 {
		return args, nil
	}
	found, err := walkLockPaths()
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, errors.New("no *.lock.yaml below the working directory; name a lock or use vaporize cache clean")
	}
	sort.Strings(found)
	return found, nil
}

// walkLockPaths lists the locks below the working directory, skipping hidden
// directories so a checkout's git and tool state is not walked.
func walkLockPaths() ([]string, error) {
	var found []string
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path != "." && strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if isLockEntry(path, entry) {
			found = append(found, filepath.ToSlash(path))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("find locks: %w", err)
	}
	return found, nil
}

// isLockEntry reports whether a walked entry is a lock to collect: a regular file
// with the lock suffix, or a symlink whose target is a regular file, because the
// lock loader opens through symlinks and dropping them would let GC sweep blobs
// the lock still references. Anything else is skipped, so a named pipe with a
// lock suffix cannot stall the sweep while it holds the exclusive GC guard. Stat
// follows the symlink but never opens the target, so a link to a pipe or device
// is rejected here without blocking.
func isLockEntry(path string, entry fs.DirEntry) bool {
	if !strings.HasSuffix(entry.Name(), ".lock.yaml") {
		return false
	}
	if entry.Type().IsRegular() {
		return true
	}
	if entry.Type()&fs.ModeSymlink == 0 {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// markedBlobs is every digest one lock references, plus the number of references the
// cache does not hold.
func markedBlobs(path string, store *cache.Cache) (map[string]struct{}, int, error) {
	loaded, err := lock.LoadLockfile(path)
	if err != nil {
		return nil, 0, err
	}
	blobs, err := locking.Blobs(loaded)
	if err != nil {
		return nil, 0, fmt.Errorf("lock %q: %w", path, err)
	}
	marked := make(map[string]struct{}, len(blobs))
	absent := 0
	for i := range blobs {
		marked[blobs[i].Digest] = struct{}{}
		if !store.Has(blobs[i].Digest) {
			absent++
		}
	}
	return marked, absent, nil
}

func reportGC(out io.Writer, locks, absent int, stats cache.GCStats, apply bool) error {
	lines := []string{fmt.Sprintf("kept %s referenced by %s", plural(stats.Kept, "cached blob"), plural(locks, "lock file"))}
	if absent != 0 {
		lines = append(lines, fmt.Sprintf("%s absent from the cache", plural(absent, "referenced blob")))
	}
	verb := "deleted with --apply"
	if apply {
		verb = "deleted"
	}
	lines = append(lines,
		fmt.Sprintf("%s %s (%s)", plural(stats.Removed, "blob"), verb, ui.HumanBytes(stats.RemovedBytes)),
		fmt.Sprintf("%s kept as recent", plural(stats.TooNew, "blob")),
	)
	if stats.Skipped != 0 {
		lines = append(lines, fmt.Sprintf("%s left alone", plural(stats.Skipped, "unrecognized cache entry")))
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(out, line); err != nil {
			return err
		}
	}
	return nil
}

// plural counts a thing without printing "1 blobs".
func plural(count int, thing string) string {
	if count == 1 {
		return fmt.Sprintf("1 %s", thing)
	}
	return fmt.Sprintf("%d %ss", count, thing)
}
