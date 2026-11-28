package deb

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// MaxPackageLineSize bounds one physical line. The longest line in the Ubuntu
// 26.04 amd64 universe index is about 20 KiB (a generated node-lodash version
// string); 1 MiB leaves room for similar generated fields without accepting
// unbounded lines.
const MaxPackageLineSize = 1 << 20

// MaxPackageFieldSize bounds an accumulated retained field value. The largest
// one observed in that index is about 20 KiB (node-lodash-packages Provides),
// so 1 MiB is roughly 50x headroom. Continuation lines are accumulated linearly
// rather than by repeated string concatenation.
const MaxPackageFieldSize = 1 << 20

// MaxPackageStanzaSize bounds the retained field values of one stanza. The
// largest observed retained stanza is about 23 KiB. Large fields such as
// Description are discarded, so they do not count.
const MaxPackageStanzaSize = 1 << 20

// MaxPackageFields bounds the distinct field names tracked for one stanza. The
// largest observed count is 34, so 256 bounds the per-stanza name map without
// constraining real packages.
const MaxPackageFields = 256

// MaxPackageStanzas bounds the records one index may decode into. The largest index
// Vapor targets holds about 80,000 stanzas, so a million leaves an order of magnitude
// of headroom while keeping the decoded records bounded independently of the bytes.
const MaxPackageStanzas = 1000000

// MaxPackageRelations bounds the comma-separated expressions one relation field may
// retain. The largest observed relation field is about 20 KiB (node-lodash-packages
// Provides), a few hundred entries at realistic sizes, so 4096 leaves an order of
// magnitude of headroom. The bound is checked by counting separators before the
// field is split, because the split itself would allocate one retained slot per
// comma and a 1 MiB field of two-byte expressions would turn into half a million
// of them before any record limit could apply.
const MaxPackageRelations = 4096

// MaxPackageRelationSlots bounds the aggregate relation expressions retained while
// decoding with one RelationBudget, across every index that budget is shared with.
// The per-field and per-stanza caps bound one record, but records multiply: the
// per-record acquisition charge is one unit, while one record may retain up to
// MaxPackageRelations expressions per relation field. The largest index Vapor
// targets holds about 80,000 stanzas with a handful of relations each, so ten
// million leaves an order of magnitude of headroom while keeping the retained
// slice slots bounded independently of the record count.
const MaxPackageRelationSlots = 10000000

// MaxPackageRelationBytes bounds the aggregate bytes of the relation fields retained
// with one RelationBudget. Retained expressions share their field's backing string,
// so those bytes are what actually stays resident; the slot bound covers the slice
// overhead on top. The relation fields of the largest target index total tens of
// MiB, so 256 MiB leaves an order of magnitude of headroom and matches the order of
// the per-index decompressed ceiling.
const MaxPackageRelationBytes = 1 << 28

// RelationBudget charges the relation slots and retained bytes of every field a
// decode splits, so aggregate relation retention stays bounded across all records
// and indexes decoded with the same budget rather than per field alone. Acquisition
// shares one budget per platform across every index it decodes; a standalone scan
// gets a fresh one.
type RelationBudget struct {
	maxSlots int
	maxBytes int
	slots    int
	bytes    int
}

// NewRelationBudget returns a budget that refuses aggregate relation retention past
// maxSlots expressions or maxBytes field bytes.
func NewRelationBudget(maxSlots, maxBytes int) *RelationBudget {
	return &RelationBudget{maxSlots: maxSlots, maxBytes: maxBytes}
}

// charge records the slots and bytes one relation field retains. It runs before the
// field is split, because strings.Split allocates one slot per comma.
func (b *RelationBudget) charge(value string) error {
	slots := strings.Count(value, ",") + 1
	b.slots += slots
	b.bytes += len(value)
	if b.slots > b.maxSlots {
		return fmt.Errorf("retained relations exceed %d expressions", b.maxSlots)
	}
	if b.bytes > b.maxBytes {
		return fmt.Errorf("retained relations exceed %d bytes", b.maxBytes)
	}
	return nil
}

// PackageOrigin is the repository source of a candidate.
type PackageOrigin struct {
	Suite     string
	Component string
}

// Relations holds raw dependency relation expressions. Parse them with
// ParseDependencyList, ParseProvidesList and ParseConflictList; semantic
// resolution is deliberately separate from index decoding.
type Relations struct {
	PreDepends []string
	Depends    []string
	Provides   []string
	Conflicts  []string
	Breaks     []string
	Replaces   []string
}

// Package is one concrete candidate decoded from an authenticated index.
type Package struct {
	Name         string
	Version      string
	Architecture string
	// MultiArch is the declared Multi-Arch value, empty when the index says
	// nothing. Only "allowed" and "foreign" let an architecture-qualified
	// dependency be met by this candidate.
	MultiArch string
	// Source is the declared source package name, empty when the index names none.
	// A binary package is usually built from a package with another name, and
	// vulnerability data and package URLs are keyed on the source.
	Source    string
	Origin    PackageOrigin
	Filename  string
	SHA256    string
	Size      int64
	Relations Relations
}

// ParsePackages decodes a verified Packages index in file order. It does not
// sort candidates; callers preserve suite/component and stanza order for ties.
// A stanza is decoded and appended as soon as it ends, so a malformed record fails
// before the rest of the index is decoded rather than after it is retained.
func ParsePackages(data []byte, index *Index, suite string) ([]Package, error) {
	var packages []Package
	err := ScanPackages(data, index, suite, func(pkg Package) error {
		packages = append(packages, pkg)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return packages, nil
}

// ScanPackages decodes a verified Packages index in file order and hands each record
// to visit as soon as its stanza ends, so a caller can match or charge a record while
// decoding instead of collecting a slice of the whole index. Every stanza is still
// validated and counts toward the stanza bound, whether or not visit retains it.
func ScanPackages(data []byte, index *Index, suite string, visit func(Package) error) error {
	return ScanPackagesBudgeted(data, index, suite,
		NewRelationBudget(MaxPackageRelationSlots, MaxPackageRelationBytes), visit)
}

// ScanPackagesBudgeted is ScanPackages with the caller's relation budget, so one
// budget charges relation retention cumulatively across every index decoded with it
// instead of once per index.
func ScanPackagesBudgeted(data []byte, index *Index, suite string, relations *RelationBudget,
	visit func(Package) error) error {
	return scanPackages(data, index, suite, MaxPackageStanzas, relations, visit)
}

// scanPackages is ScanPackages with an explicit stanza bound and relation budget, so
// the bounds can be reached without building a million-record index.
func scanPackages(data []byte, index *Index, suite string, maxStanzas int, relations *RelationBudget,
	visit func(Package) error) error {
	if suite == "" || index.Component == "" || index.Architecture == "" {
		return errors.New("package index origin is incomplete")
	}
	decoded := 0
	return scanPackageStanzas(data, func(fields map[string]string) error {
		decoded++
		if decoded > maxStanzas {
			return fmt.Errorf("package index exceeds %d stanzas", maxStanzas)
		}
		pkg, err := packageFromFields(fields, index, suite, relations)
		if err != nil {
			return err
		}
		return visit(pkg)
	})
}

func packageFromFields(fields map[string]string, index *Index, suite string, budget *RelationBudget) (Package, error) {
	if err := requireFields(fields, "package", "version", "architecture", "filename", "size", "sha256"); err != nil {
		return Package{}, err
	}
	name, version, architecture, err := packageIdentity(fields, index)
	if err != nil {
		return Package{}, err
	}
	filename, sha256, size, err := packageArchive(fields, name)
	if err != nil {
		return Package{}, err
	}
	relations, err := packageRelations(fields, budget)
	if err != nil {
		return Package{}, fmt.Errorf("package record %q has malformed relations: %w", name, err)
	}
	multiArch, err := packageMultiArch(fields)
	if err != nil {
		return Package{}, err
	}
	source, err := packageSource(fields)
	if err != nil {
		return Package{}, err
	}
	return Package{
		Name:         name,
		Version:      version,
		Architecture: architecture,
		MultiArch:    multiArch,
		Source:       source,
		Origin:       PackageOrigin{Suite: suite, Component: index.Component},
		Filename:     filename,
		SHA256:       sha256,
		Size:         size,
		Relations:    relations,
	}, nil
}

// packageMultiArch reads the declared Multi-Arch value. An unrecognized value is
// refused rather than treated as absent: it decides whether an architecture-
// qualified dependency may be met, and guessing would select a package the release
// does not offer for it.
func packageMultiArch(fields map[string]string) (string, error) {
	switch value := strings.TrimSpace(fields["multi-arch"]); value {
	case "", "no", "same", "foreign", "allowed":
		return value, nil
	default:
		return "", fmt.Errorf("package record %q has unsupported multi-arch %q", fields["package"], value)
	}
}

func requireFields(fields map[string]string, names ...string) error {
	for _, name := range names {
		if fields[name] == "" {
			return fmt.Errorf("package record is missing %s", name)
		}
	}
	return nil
}

// packageSource reads the declared source package name. The field may carry the
// source version in parentheses, which describes a different thing than the source
// name and is dropped rather than confused with it.
func packageSource(fields map[string]string) (string, error) {
	source, _, _ := strings.Cut(strings.TrimSpace(fields["source"]), " (")
	if source == "" {
		return "", nil
	}
	if !validPackageName(source) {
		return "", fmt.Errorf("package record %q has an invalid source %q", fields["package"], source)
	}
	return source, nil
}

func packageIdentity(fields map[string]string, index *Index) (name, version, architecture string, err error) {
	name = fields["package"]
	if !validPackageName(name) {
		return "", "", "", fmt.Errorf("package record %q has an invalid name", name)
	}
	version = fields["version"]
	if !validPackageVersion(version) {
		return "", "", "", fmt.Errorf("package record %q has an invalid version", name)
	}
	architecture = fields["architecture"]
	if architecture != ArchitectureAll && architecture != index.Architecture {
		return "", "", "", fmt.Errorf("package record %q has architecture %q outside index architecture %q", name,
			architecture, index.Architecture)
	}
	return name, version, architecture, nil
}

func packageArchive(fields map[string]string, name string) (filename, sha256 string, size int64, err error) {
	filename = fields["filename"]
	if !safeRelativePath(filename) || !strings.HasSuffix(filename, ".deb") || strings.ContainsAny(filename, "?#") {
		return "", "", 0, fmt.Errorf("package record %q has an invalid filename", name)
	}
	if !isSHA256Hex(fields["sha256"]) {
		return "", "", 0, fmt.Errorf("package record %q has an invalid SHA256", name)
	}
	if !isDecimal(fields["size"]) {
		return "", "", 0, fmt.Errorf("package record %q has an invalid size", name)
	}
	size, err = strconv.ParseInt(fields["size"], 10, 64)
	if err != nil {
		return "", "", 0, fmt.Errorf("package record %q has an invalid size", name)
	}
	return filename, strings.ToLower(fields["sha256"]), size, nil
}

func packageRelations(fields map[string]string, budget *RelationBudget) (Relations, error) {
	var relations Relations
	fieldsToTargets := []struct {
		name   string
		target *[]string
	}{
		{"pre-depends", &relations.PreDepends},
		{"depends", &relations.Depends},
		{"provides", &relations.Provides},
		{"conflicts", &relations.Conflicts},
		{"breaks", &relations.Breaks},
		{"replaces", &relations.Replaces},
	}
	for _, field := range fieldsToTargets {
		expressions, err := splitRelations(fields[field.name], budget)
		if err != nil {
			return Relations{}, fmt.Errorf("%s: %w", field.name, err)
		}
		*field.target = expressions
	}
	return relations, nil
}

func splitRelations(value string, budget *RelationBudget) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	// Count separators before splitting: strings.Split allocates one slot per
	// comma, so the bound has to be known before that allocation happens.
	if strings.Count(value, ",") >= MaxPackageRelations {
		return nil, fmt.Errorf("exceeds %d relations", MaxPackageRelations)
	}
	// Charge the aggregate before the split allocates: one budget spans every
	// record and index decoded with it, so retained slots and bytes stay bounded
	// cumulatively, not just per field.
	if err := budget.charge(value); err != nil {
		return nil, err
	}
	parts := strings.Split(value, ",")
	expressions := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, errors.New("empty relation")
		}
		expressions = append(expressions, part)
	}
	return expressions, nil
}

func validFieldName(name string) bool {
	if name == "" || !isAlphanumeric(name[0]) {
		return false
	}
	for _, c := range []byte(name[1:]) {
		if !isAlphanumeric(c) && c != '-' {
			return false
		}
	}
	return true
}

func isAlphanumeric(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// ArchitectureAll is the architecture a package declares when its content fits every
// platform.
const ArchitectureAll = "all"

func validPackageName(name string) bool {
	if len(name) < 2 || ((name[0] < 'a' || name[0] > 'z') && (name[0] < '0' || name[0] > '9')) {
		return false
	}
	for _, c := range []byte(name) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '+' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func validPackageVersion(version string) bool {
	_, err := ParseVersion(version)
	return err == nil
}

func isDecimal(value string) bool {
	if value == "" {
		return false
	}
	for _, c := range []byte(value) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range []byte(value) {
		if !isHex(c) {
			return false
		}
	}
	return true
}
