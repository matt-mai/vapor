package synthesis

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/matt-mai/vapor/internal/vfs"
)

// StatusPath is where dpkg records the state of every package it knows about.
const StatusPath = "/var/lib/dpkg/status"

// InfoDir is where dpkg keeps the per-package files it reads beside the status
// records, one set per package.
const InfoDir = "/var/lib/dpkg/info"

// MaxControlStanzaSize bounds one control stanza accepted for the database.
const MaxControlStanzaSize = 1 << 20

const (
	fieldPackage      = "Package"
	fieldVersion      = "Version"
	fieldArchitecture = "Architecture"
	fieldStatus       = "Status"
	fieldMultiArch    = "Multi-Arch"
)

// PackageStatus says whether the image holds a package whole or only through a
// slice of it.
type PackageStatus string

const (
	// StatusInstalled marks a whole package, whose every file is present.
	StatusInstalled PackageStatus = "whole"
	// StatusSliced marks a sliced package: only its selected files are present.
	// Scanners read records, so a slice stays visible to vulnerability scanning
	// instead of silently disappearing, whatever the database says about statuses.
	StatusSliced PackageStatus = "sliced"
)

// installedStatus is the Status field dpkg reads for a package it may treat as
// installed. It is only ever written when every record describes a whole package.
const installedStatus = "install ok installed"

// PackageDatabaseOrigin attributes every record to the package database itself
// rather than to a slice, because a whole package and a slice of it share one
// record.
var PackageDatabaseOrigin = vfs.Origin{Path: "filesystem.packages"}

// FileLists writes the list of files each package contributed to the image, at
// the path dpkg looks for it. Without that file every dpkg query warns that the
// files list is missing, `dpkg -L` prints nothing and `dpkg --verify` cannot tell
// a complete package from one whose files are gone. dpkg reads a list only
// alongside a record it accepts as installed, so a list is inert in a database
// that omits Status; one is written anyway, because a whole-package image reads
// it and dropping it would make the two shapes differ by more than the status.
//
// The list describes the image as the caller presents it, so a build writes it
// after hardening: a package's stripped documentation is no longer in the image
// and listing it would make `dpkg --verify` report it missing. A package whose
// content hardening removed entirely gets neither a list nor a status record.
func FileLists(tree *vfs.Tree, packages []PackageState) error {
	if tree == nil {
		return errors.New("package file lists require an image tree")
	}
	if err := checkContributors(packages); err != nil {
		return err
	}
	owned, files := ownedPaths(tree)
	for index := range packages {
		pkg := &packages[index]
		name, err := fileListName(pkg)
		if err != nil {
			return err
		}
		contributor := pkg.contributor()
		if !files[contributor] {
			continue
		}
		if err := writeFile(tree, InfoDir+"/"+name+".list",
			encodeFileList(owned[contributor]), PackageDatabaseOrigin); err != nil {
			return err
		}
	}
	return nil
}

// PackageState is one package the image contains, described by the control
// stanza of the verified package it came from. Status says whether every file of
// it is present or only a slice of it, which decides how the whole database is
// written.
type PackageState struct {
	Name         string
	Version      string
	Architecture string
	Status       PackageStatus
	Control      []byte
	// Contributor is the tree contributor whose payload carried the files. A local
	// package is locked under the name its artifact was declared with, which the
	// specification may choose differently from the package inside it, so the
	// package's identity and its contributor are not the same name. Empty means the
	// package name.
	Contributor string
}

// contributor is the name the tree records the package's files under.
func (pkg *PackageState) contributor() string {
	if pkg.Contributor != "" {
		return pkg.Contributor
	}
	return pkg.Name
}

// checkContributors refuses a contributor name shared by two different packages. A
// local DEB is recorded under the alias its artifact was declared with, and that
// alias can be a repository package's own name; the tree then records both
// payloads under one name and cannot tell whose files are whose, so the collision
// fails the build instead of attributing the alias's files to the package.
func checkContributors(packages []PackageState) error {
	claimed := make(map[string]string, len(packages))
	for index := range packages {
		pkg := &packages[index]
		contributor := pkg.contributor()
		if other, taken := claimed[contributor]; taken && other != pkg.Name {
			return fmt.Errorf("contributor %q carries both package %q and package %q",
				contributor, other, pkg.Name)
		}
		claimed[contributor] = pkg.Name
	}
	return nil
}

// PackageDatabase writes dpkg status records for the packages in the image. It
// never runs dpkg or a maintainer script: the records are derived from verified
// control stanzas, so the image describes itself without a package manager
// having configured it.
//
// A record carries no Status field when the image holds any package only through
// a slice. dpkg then reads every record as not-installed, which keeps a package
// manager from seeing a broken package or an upgrade it cannot perform; the
// tradeoff is that dpkg cannot tell that a package is installed either. An image
// whose packages are all whole carries a Status field per record instead and
// reads normally to both dpkg and a package manager.
//
// A package that contributed no file is left out. Its record would claim a
// package the image does not have: a slice whose content is only directories and
// symlinks leaves nothing behind, while the record makes a scanner report the
// package's advisories against an image that cannot execute its code. What the
// image contains is what the tree holds, so a record follows the files.
//
// Records the image already carries and no selected package accounts for are
// kept verbatim, so an artifact-supplied record survives.
func PackageDatabase(tree *vfs.Tree, packages []PackageState) error {
	if tree == nil {
		return errors.New("package database synthesis requires an image tree")
	}
	if err := checkContributors(packages); err != nil {
		return err
	}
	_, files := ownedPaths(tree)
	records, err := statusRecords(packages)
	if err != nil {
		return err
	}
	records = recordsWithFiles(records, filesByPackage(packages, files))
	existing, err := existingStanzas(tree)
	if err != nil {
		return err
	}
	content := encodeStatus(records, uncoveredStanzas(existing, records))
	if len(content) == 0 {
		return nil
	}
	return writeFile(tree, StatusPath, content, PackageDatabaseOrigin)
}

// recordsWithFiles keeps the records of packages that own at least one regular
// file. Validation runs over every package, so a malformed stanza is still an
// error even when the package no longer contributes a record.
func recordsWithFiles(records []statusRecord, files map[string]bool) []statusRecord {
	kept := make([]statusRecord, 0, len(records))
	for _, record := range records {
		if files[record.name] {
			kept = append(kept, record)
		}
	}
	return kept
}

// filesByPackage reports which packages own a regular file, reading each package's
// files from the contributor that carried them.
func filesByPackage(packages []PackageState, files map[string]bool) map[string]bool {
	owned := make(map[string]bool, len(packages))
	for index := range packages {
		if files[packages[index].contributor()] {
			owned[packages[index].Name] = true
		}
	}
	return owned
}

// ownedPaths groups the image entries by the package whose payload carried them,
// and reports which packages own a regular file. An implicit ancestor was never in
// a package, so it is not owned by one.
func ownedPaths(tree *vfs.Tree) (paths map[string][]string, files map[string]bool) {
	paths = make(map[string][]string)
	files = make(map[string]bool)
	listed := make(map[string]map[string]struct{})
	for _, entry := range tree.Entries() {
		if entry.Implicit {
			continue
		}
		for _, origin := range entry.Origins {
			if origin.Package == "" {
				continue
			}
			if entry.Kind == vfs.File {
				files[origin.Package] = true
			}
			recordPath(paths, listed, origin.Package, entry.Path)
		}
	}
	return paths, files
}

// recordPath appends one path to a package's list the first time the package owns
// it. A path the same package contributed through more than one artifact is listed
// once, because dpkg reads a repeated line as two files.
func recordPath(paths map[string][]string, listed map[string]map[string]struct{}, pkg, p string) {
	seen := listed[pkg]
	if seen == nil {
		seen = make(map[string]struct{})
		listed[pkg] = seen
	}
	if _, duplicate := seen[p]; duplicate {
		return
	}
	seen[p] = struct{}{}
	paths[pkg] = append(paths[pkg], p)
}

// fileListName is the file dpkg reads one package's list from. dpkg qualifies a
// name with the architecture only for a `Multi-Arch: same` package, which is the
// only kind that can be present twice; qualifying any other package makes dpkg
// look for a file nothing wrote.
func fileListName(pkg *PackageState) (string, error) {
	if pkg.Name == "" {
		return "", errors.New("package file list entry has no name")
	}
	fields, err := parseControlStanza(pkg.Name, pkg.Control)
	if err != nil {
		return "", err
	}
	for _, field := range fields {
		if field.name != fieldMultiArch || field.value != "same" {
			continue
		}
		if pkg.Architecture == "" {
			return "", fmt.Errorf("package %q is %s: same but has no architecture", pkg.Name, fieldMultiArch)
		}
		return pkg.Name + ":" + pkg.Architecture, nil
	}
	return pkg.Name, nil
}
func encodeFileList(paths []string) []byte {
	if len(paths) == 0 {
		return nil
	}
	return []byte(strings.Join(paths, "\n") + "\n")
}

// statusRecord is one validated stanza ready to be written.
type statusRecord struct {
	name         string
	architecture string
	version      string
	sliced       bool
	fields       []controlField
}

func statusRecords(packages []PackageState) ([]statusRecord, error) {
	records := make([]statusRecord, 0, len(packages))
	for index := range packages {
		record, err := statusRecordFor(&packages[index])
		if err != nil {
			return nil, err
		}
		records = append(records, record)
	}
	slices.SortFunc(records, func(first, second statusRecord) int {
		if order := strings.Compare(first.name, second.name); order != 0 {
			return order
		}
		return strings.Compare(first.architecture, second.architecture)
	})
	return mergeStatusRecords(records)
}
func statusRecordFor(pkg *PackageState) (statusRecord, error) {
	switch pkg.Status {
	case StatusInstalled, StatusSliced:
	case "":
		return statusRecord{}, fmt.Errorf("package %q has no status", pkg.Name)
	default:
		return statusRecord{}, fmt.Errorf("package %q has an invalid status %q", pkg.Name, pkg.Status)
	}
	if pkg.Name == "" {
		return statusRecord{}, errors.New("package database entry has no name")
	}
	fields, err := parseControlStanza(pkg.Name, pkg.Control)
	if err != nil {
		return statusRecord{}, err
	}
	fields = dropStatusFields(fields)
	if err := checkControlIdentity(pkg, fields); err != nil {
		return statusRecord{}, err
	}
	if err := requireControlFields(pkg.Name, fields); err != nil {
		return statusRecord{}, err
	}
	return statusRecord{
		name:         pkg.Name,
		architecture: pkg.Architecture,
		version:      pkg.Version,
		sliced:       pkg.Status == StatusSliced,
		fields:       fields,
	}, nil
}

// requireControlFields rejects a stanza a scanner cannot attribute to a package,
// because a record without an identity is worse than no record at all.
func requireControlFields(name string, fields []controlField) error {
	for _, required := range []string{fieldPackage, fieldVersion} {
		if !slices.ContainsFunc(fields, func(field controlField) bool { return field.name == required }) {
			return fmt.Errorf("package %q control stanza has no %s field", name, required)
		}
	}
	return nil
}

// dropStatusFields removes any Status field from a control stanza. The database's
// Status is synthesized from the package state, so a retained one would appear
// twice and a consumer could read the contradictory value instead.
func dropStatusFields(fields []controlField) []controlField {
	kept := fields[:0]
	for _, field := range fields {
		if strings.EqualFold(field.name, fieldStatus) {
			continue
		}
		kept = append(kept, field)
	}
	return kept
}

// mergeStatusRecords collapses records for the same package and architecture. A
// whole package and a slice of it share one record, and the whole package wins
// because it is the stronger claim.
func mergeStatusRecords(records []statusRecord) ([]statusRecord, error) {
	merged := make([]statusRecord, 0, len(records))
	for _, record := range records {
		last := len(merged) - 1
		if last < 0 || merged[last].name != record.name || merged[last].architecture != record.architecture {
			merged = append(merged, record)
			continue
		}
		if merged[last].version != record.version {
			return nil, fmt.Errorf("package %q is recorded at versions %q and %q",
				record.name, merged[last].version, record.version)
		}
		if !record.sliced {
			merged[last].sliced = false
		}
	}
	return merged, nil
}
func encodeStatus(records []statusRecord, existing []statusStanza) []byte {
	// A record with no Status field reads as not-installed to dpkg, which is what
	// holds the whole database together: a package manager sees no broken package
	// to repair and no phantom upgrade, but dpkg cannot know a package is
	// installed. The two shapes cannot be mixed -- a recorded whole package's
	// relations would point at packages the database says are not there -- so one
	// slice anywhere means the whole database omits Status.
	describe := !slices.ContainsFunc(records, func(record statusRecord) bool { return record.sliced })
	var buffer strings.Builder
	for index := range records {
		writeRecord(&buffer, &records[index], describe)
	}
	for _, stanza := range existing {
		text := stanza.text
		if !describe {
			// A record the image already carried can name a status too, and one
			// status field anywhere is what mixes the two shapes.
			text = withoutStatusField(text)
		}
		buffer.WriteString(text)
		buffer.WriteString("\n\n")
	}
	return []byte(buffer.String())
}

// writeRecord appends one record's fields, deriving the Status field beside the
// package name when the database declares statuses.
func writeRecord(buffer *strings.Builder, record *statusRecord, describe bool) {
	for _, field := range record.fields {
		buffer.WriteString(field.name)
		buffer.WriteString(": ")
		buffer.WriteString(field.value)
		buffer.WriteString("\n")
		if field.name == fieldPackage && describe {
			buffer.WriteString(fieldStatus + ": ")
			buffer.WriteString(installedStatus)
			buffer.WriteString("\n")
		}
	}
	buffer.WriteString("\n")
}

// withoutStatusField removes the Status field from a carried-over stanza, leaving
// its other fields as they were written.
func withoutStatusField(text string) string {
	lines := strings.Split(text, "\n")
	kept := lines[:0]
	for _, line := range lines {
		if name, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(name, fieldStatus) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}
