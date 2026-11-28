package closure

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

// maxMetadataSize is the uncompressed size a section Vapor reads may claim.
//
// An uncompressed section cannot grow past the file that holds it, but a compressed
// one is expanded to the size its header states, so a few kilobytes can ask for
// gigabytes. Exhausting memory ends the process, where a refused object is a reported
// failure. No image ships a name table or dynamic string table this large.
const maxMetadataSize = 8 << 20

// errMetadataLimit is the reason a section's compressed claim is refused.
var errMetadataLimit = errors.New("compressed ELF metadata exceeds the size limit")

// errMetadataReadLimit is the reason a section read as it lies, without a
// compression claim, is refused.
var errMetadataReadLimit = errors.New("uncompressed ELF metadata exceeds the size limit")

// errDynamicStringsLimit is the reason an object is refused when the dynamic strings
// it would copy together exceed the size limit.
var errDynamicStringsLimit = errors.New("copied dynamic strings exceed the size limit")

// errDynamicScanLimit is the reason an object is refused when the preflight's search
// for the end of its dynamic strings would scan more than maxStringScanWork bytes.
var errDynamicScanLimit = errors.New("dynamic string scan exceeds the work limit")

// errSearchPathLimit is the reason an object is refused when the search path
// expanded from its RPATH/RUNPATH would exceed the size limit.
var errSearchPathLimit = errors.New("expanded ELF search path exceeds the size limit")

// errSectionNamesLimit is the reason an object is refused when the section names the
// parser would copy out of its name table would together exceed the size limit.
var errSectionNamesLimit = errors.New("copied section names exceed the size limit")

// errHeaderTableLimit is the reason an object is refused when one of its complete
// header tables does not end within the bytes the file actually holds.
var errHeaderTableLimit = errors.New("ELF header table extends beyond the end of the file")

// sized is one object's complete bytes: a reader over them that also reports their
// length, which is the only limit the header fields are checked against.
type sized interface {
	io.ReaderAt
	Size() int64
}

// maxStringScanWork bounds the total bytes spent looking for the terminator of the
// dynamic strings. Every string entry scans the table from its own offset, so a
// table whose strings never terminate makes each entry rescan to the table's end;
// the total is capped instead of trusted. A table of terminated strings scans at
// most its copied total plus one byte per entry, which stays well under this.
const maxStringScanWork = 2 * maxMetadataSize

// zlibMagic begins a legacy-compressed section: "ZLIB" followed by the uncompressed
// size as a big-endian uint64. debug/elf applies it to sections named .zdebug*.
const zlibMagic = "ZLIB"

// zdebugPrefix is the section-name prefix that marks a legacy-compressed section.
const zdebugPrefix = ".zdebug"

// The record lengths and field offsets below are the ELF specification's, read from
// raw bytes because debug/elf only exposes them after it has already expanded a
// section.
const (
	elfHeader32 = 52
	elfHeader64 = 64
	section32   = 40
	section64   = 64
	chdr32      = 12
	chdr64      = 24
)

// table locates the header tables of an ELF file header: the section table and
// the program table, each by offset, entry size and count.
type table struct {
	class       elf.Class
	order       binary.ByteOrder
	offset      int64
	entsize     int
	count       uint16
	nameIndex   uint16
	progOffset  int64
	progEntsize int
	progCount   uint16
}

// offsetOf turns a file offset read from a header into one the reader accepts. An
// offset that does not fit is unusable, so it becomes negative and fails the caller's
// check.
func offsetOf(value uint64) int64 {
	if value > math.MaxInt64 {
		return -1
	}
	return int64(value)
}

// rawSection is the part of a section header a metadata bound needs.
type rawSection struct {
	flags  uint64
	offset int64
	size   uint64
}

// readTable reads the file header fields that locate the section table. It reports
// false when the data holds no header this check can read, leaving the diagnosis to
// debug/elf.
func readTable(data io.ReaderAt) (table, bool) {
	var header [elfHeader64]byte
	n, _ := data.ReadAt(header[:], 0)
	if n < elfHeader32 || string(header[:4]) != elfMagic {
		return table{}, false
	}
	t := table{class: elf.Class(header[4])}
	switch elf.Data(header[5]) {
	case elf.ELFDATA2LSB:
		t.order = binary.LittleEndian
	case elf.ELFDATA2MSB:
		t.order = binary.BigEndian
	default:
		return table{}, false
	}
	switch t.class {
	case elf.ELFCLASS32:
		t.progOffset = int64(t.order.Uint32(header[28:]))
		t.progEntsize = int(t.order.Uint16(header[42:]))
		t.progCount = t.order.Uint16(header[44:])
		t.offset = int64(t.order.Uint32(header[32:]))
		t.entsize = int(t.order.Uint16(header[46:]))
		t.count = t.order.Uint16(header[48:])
		t.nameIndex = t.order.Uint16(header[50:])
	case elf.ELFCLASS64:
		t.progOffset = offsetOf(t.order.Uint64(header[32:]))
		t.progEntsize = int(t.order.Uint16(header[54:]))
		t.progCount = t.order.Uint16(header[56:])
		t.offset = offsetOf(t.order.Uint64(header[40:]))
		t.entsize = int(t.order.Uint16(header[58:]))
		t.count = t.order.Uint16(header[60:])
		t.nameIndex = t.order.Uint16(header[62:])
	default:
		return table{}, false
	}
	return t, t.offset >= 0 && t.progOffset >= 0
}

// section reads one section header record.
func (t table) section(data io.ReaderAt, index int) (rawSection, bool) {
	length := section64
	if t.class == elf.ELFCLASS32 {
		length = section32
	}
	if index < 0 || t.entsize < length {
		return rawSection{}, false
	}
	record := make([]byte, length)
	if _, err := data.ReadAt(record, t.offset+int64(index*t.entsize)); err != nil {
		return rawSection{}, false
	}
	var section rawSection
	if t.class == elf.ELFCLASS32 {
		section = rawSection{
			flags:  uint64(t.order.Uint32(record[8:])),
			offset: int64(t.order.Uint32(record[16:])),
			size:   uint64(t.order.Uint32(record[20:])),
		}
	} else {
		section = rawSection{
			flags:  t.order.Uint64(record[8:]),
			offset: offsetOf(t.order.Uint64(record[24:])),
			size:   t.order.Uint64(record[32:]),
		}
	}
	return section, section.offset >= 0
}

// zlibClaimAt reads the legacy compression claim at the start of a section's data:
// the uncompressed size as a big-endian uint64 after the "ZLIB" magic. debug/elf
// applies this form to sections named .zdebug*, once it has read their names.
func zlibClaimAt(data io.ReaderAt, offset int64) (uint64, bool) {
	if offset < 0 {
		return 0, false
	}
	var header [12]byte
	if _, err := data.ReadAt(header[:], offset); err != nil {
		return 0, false
	}
	if string(header[:4]) != zlibMagic {
		return 0, false
	}
	return binary.BigEndian.Uint64(header[4:]), true
}

// expansion refuses a section whose read debug/elf would make grow past
// maxMetadataSize bytes. Both compression forms are read from the raw bytes,
// because debug/elf only exposes a claim after it has already expanded the
// section. The name is not available here — for the section name table it is the
// content being checked — and a valid string table begins with a NUL byte, so the
// magic alone identifies the legacy form. A section read as it lies has no claim,
// so its own size is the bound. An unreadable header is left for debug/elf to
// report.
func (t table) expansion(data io.ReaderAt, section rawSection) error {
	if section.flags&uint64(elf.SHF_COMPRESSED) != 0 {
		return t.compressedHeader(data, section)
	}
	if section.size > maxMetadataSize {
		return errMetadataReadLimit
	}
	if claim, ok := zlibClaimAt(data, section.offset); ok && claim > maxMetadataSize {
		return errMetadataLimit
	}
	return nil
}

// compressedClaim reads the uncompressed size an SHF_COMPRESSED section's
// compression header claims.
func (t table) compressedClaim(data io.ReaderAt, section rawSection) (uint64, bool) {
	length := chdr64
	if t.class == elf.ELFCLASS32 {
		length = chdr32
	}
	record := make([]byte, length)
	if _, err := data.ReadAt(record, section.offset); err != nil {
		return 0, false
	}
	expanded := uint64(t.order.Uint32(record[4:]))
	if t.class == elf.ELFCLASS64 {
		expanded = t.order.Uint64(record[8:])
	}
	return expanded, true
}

// compressedHeader refuses an SHF_COMPRESSED section whose compression header
// claims more than maxMetadataSize uncompressed bytes.
func (t table) compressedHeader(data io.ReaderAt, section rawSection) error {
	if expanded, ok := t.compressedClaim(data, section); ok && expanded > maxMetadataSize {
		return errMetadataLimit
	}
	return nil
}

// nameTableSize reports the bytes the parse reads the section name table at: the
// compression header's claim for an SHF_COMPRESSED section, and the section's own
// size otherwise. debug/elf reads an unflagged name table raw — it has to, to learn
// the section names that would say the table is a .zdebug* one — so a legacy "ZLIB"
// claim in an unflagged table is not a size the parse expands to, and the raw size
// is the cost charged here.
func (t table) nameTableSize(data io.ReaderAt, section rawSection) uint64 {
	if section.flags&uint64(elf.SHF_COMPRESSED) != 0 {
		if claim, ok := t.compressedClaim(data, section); ok {
			return claim
		}
	}
	return section.size
}

// checkNameTableExpansion refuses an object whose section name table would be read
// or expanded past maxMetadataSize bytes, or whose section names would be copied
// past it in total. debug/elf copies the section names out of that table while
// parsing, before any post-parse guard runs, so both its plain size and its
// compressed claim are bounded here, from the raw section header: once the parsed
// file exists, the copies have already happened. Each copied name is at most the
// whole table as the parse reads it, so the copies together are bounded by the
// section count times that size, and a header table that points every section at
// the same long name is refused by that product before the parse makes the copies.
func checkNameTableExpansion(data io.ReaderAt) error {
	t, ok := readTable(data)
	if !ok || t.offset == 0 {
		return nil
	}
	// An extended count keeps the real section count, and an extended name index the
	// real index, in section 0. Reading those would mean a second section-header
	// parser for an object that is untrusted anyway, and an image object with 0xff00
	// sections is not something the check has to support, so the form is refused.
	if t.count == 0 || t.nameIndex == uint16(elf.SHN_XINDEX) {
		return errors.New("ELF section table uses an extended section count or name index")
	}
	if t.nameIndex == 0 || t.nameIndex >= t.count {
		return nil
	}
	section, ok := t.section(data, int(t.nameIndex))
	if !ok {
		return nil
	}
	if err := t.expansion(data, section); err != nil {
		return err
	}
	// The product is checked without overflowing: a name table claiming close to
	// 2^64 bytes times a section count would wrap a plain count*size product.
	if size := t.nameTableSize(data, section); size > 0 && uint64(t.count) > maxMetadataSize/size {
		return errSectionNamesLimit
	}
	return nil
}

// checkHeaderTables refuses an object whose complete section or program header
// table does not end within the file's actual bytes. Both tables are located
// entirely by header fields — offset, count and entry size — which untrusted
// content can inflate, so before the parse trusts them each complete table, its
// offset plus its count times its entry size, is bounded by the input's real
// length. A table claiming to reach past the end of the file is refused rather
// than left for the parser to read piecemeal.
func checkHeaderTables(data sized) error {
	t, ok := readTable(data)
	if !ok {
		return nil
	}
	size := data.Size()
	if size < 0 {
		return nil
	}
	tables := []struct {
		offset  int64
		entsize int
		count   uint16
	}{
		{t.offset, t.entsize, t.count},
		{t.progOffset, t.progEntsize, t.progCount},
	}
	for _, h := range tables {
		if h.count == 0 || h.offset < 0 {
			continue
		}
		// The entry size and count come from uint16 header fields, so their
		// product always fits; the offset is compared before adding, so the
		// extent cannot overflow either.
		span := int64(h.entsize) * int64(h.count)
		if h.offset > size || span > size-h.offset {
			return errHeaderTableLimit
		}
	}
	return nil
}

// claimedExpansion reports the uncompressed size debug/elf will expand a parsed
// section to when it reads the section's data, and whether the section is
// compressed at all. An SHF_COMPRESSED section states the size in its compression
// header, which the parser has already read into Size. A legacy .zdebug section
// states it in a big-endian uint64 after the "ZLIB" magic at the start of the
// section data, which debug/elf applies only once the section has its name, so it
// is read from the raw bytes here.
func claimedExpansion(data io.ReaderAt, section *elf.Section) (uint64, bool) {
	if section.Flags&elf.SHF_COMPRESSED != 0 {
		return section.Size, true
	}
	if !strings.HasPrefix(section.Name, zdebugPrefix) {
		return 0, false
	}
	return zlibClaimAt(data, offsetOf(section.Offset))
}

// checkDynamicExpansion refuses an object whose dynamic section, or the string table
// it links to, is read past maxMetadataSize bytes or claims more than that when
// expanded, and whose copied dynamic strings would together exceed the same limit.
// Both compression forms are covered: the SHF_COMPRESSED header the parser reads, and
// the legacy "ZLIB" header debug/elf applies to .zdebug sections. Parsing reads
// neither section, so this runs on the parsed file and covers every later read of
// them.
func checkDynamicExpansion(data io.ReaderAt, file *elf.File) error {
	dynamic := file.SectionByType(elf.SHT_DYNAMIC)
	if dynamic == nil {
		return nil
	}
	if err := checkDynamicSegment(file, dynamic); err != nil {
		return err
	}
	sections := []*elf.Section{dynamic}
	if dynamic.Link != 0 && int(dynamic.Link) < len(file.Sections) {
		sections = append(sections, file.Sections[dynamic.Link])
	}
	for _, section := range sections {
		if err := checkSectionExpansion(data, section); err != nil {
			return err
		}
	}
	if len(sections) == 2 {
		if err := checkDynamicStrings(file, dynamic, sections[1]); err != nil {
			return err
		}
		return checkLinkedStrtab(file, dynamic, sections[1])
	}
	return nil
}

// checkDynamicSegment refuses a dynamic section that does not describe the
// PT_DYNAMIC segment. Every read of the dynamic entries goes through the
// section, so it must be the segment the loader reads: a section elsewhere in
// the file would certify entries the runtime never runs and miss ones it does.
func checkDynamicSegment(file *elf.File, dynamic *elf.Section) error {
	if prog := dynamicSegment(file); prog != nil && !sectionDescribesSegment(dynamic, prog) {
		return errors.New("dynamic section does not describe the PT_DYNAMIC segment")
	}
	return nil
}

// checkSectionExpansion refuses one section whose read debug/elf would make grow
// past maxMetadataSize bytes, whether through a compression claim or a plain size.
func checkSectionExpansion(data io.ReaderAt, section *elf.Section) error {
	if claimed, ok := claimedExpansion(data, section); ok && claimed > maxMetadataSize {
		return fmt.Errorf("%s: %w", section.Name, errMetadataLimit)
	}
	// A section read as it lies has no claim, so its own size bounds the read
	// the preflight and every later reader would make of it.
	if section.Flags&elf.SHF_COMPRESSED == 0 && section.Size > maxMetadataSize {
		return fmt.Errorf("%s: %w", section.Name, errMetadataReadLimit)
	}
	return nil
}

// checkLinkedStrtab verifies that the string table the dynamic section links to
// is the runtime string table. The loader resolves dynamic strings
// through the DT_STRTAB entry of the PT_DYNAMIC segment — a virtual address a
// PT_LOAD segment maps to a file offset, bounded by DT_STRSZ — while debug/elf
// reads the linked section, and a string offset is resolved against the base of
// whatever table is read, so unless that section begins where the runtime table
// begins and covers it, the same offset can name different strings in the two
// reads.
func checkLinkedStrtab(file *elf.File, dynamic, strtab *elf.Section) error {
	if dynamicSegment(file) == nil {
		return nil
	}
	entries, err := runtimeDynamicEntries(file, dynamic)
	if err != nil || entries == nil {
		return nil // left for the later read of the section to report
	}
	entrySize := 8
	if file.Class == elf.ELFCLASS64 {
		entrySize = 16
	}
	strtabAddr, strsz, haveStrtab := uint64(0), uint64(0), false
scan:
	for off := 0; off+entrySize <= len(entries); off += entrySize {
		tag, value := dynEntry(file.ByteOrder, file.Class, entries[off:])
		switch tag {
		case uint64(elf.DT_NULL):
			break scan
		case uint64(elf.DT_STRTAB):
			strtabAddr, haveStrtab = value, true
		case uint64(elf.DT_STRSZ):
			strsz = value
		}
	}
	if !haveStrtab {
		return nil
	}
	offset, ok := vaddrFileOffset(file, strtabAddr)
	if !ok {
		return errors.New("runtime dynamic string table is not backed by a load segment")
	}
	// The linked section must share the runtime table's base and mapped range:
	// starting earlier would let an offset name a different string than the
	// loader resolves, and a shorter range would leave bytes the loader reads
	// unread and unbounded by the section checks.
	if strtab.Offset != offset || strsz > strtab.Size {
		return errors.New("linked string table does not describe the runtime dynamic string table")
	}
	return nil
}

// vaddrFileOffset maps a virtual address to the file offset the PT_LOAD segment
// backing it holds it at.
func vaddrFileOffset(file *elf.File, vaddr uint64) (uint64, bool) {
	for _, prog := range file.Progs {
		if prog.Type != elf.PT_LOAD || vaddr < prog.Vaddr || vaddr-prog.Vaddr >= prog.Filesz {
			continue
		}
		delta := vaddr - prog.Vaddr
		if prog.Off > math.MaxUint64-delta {
			return 0, false
		}
		return prog.Off + delta, true
	}
	return 0, false
}

// isStringDynTag reports whether debug/elf copies the value of a dynamic tag out of
// the dynamic string table as a Go string.
func isStringDynTag(tag uint64) bool {
	switch tag {
	case uint64(elf.DT_NEEDED), uint64(elf.DT_SONAME), uint64(elf.DT_RPATH), uint64(elf.DT_RUNPATH):
		return true
	}
	return false
}

// checkDynamicStrings refuses an object whose copied dynamic strings would together
// exceed maxMetadataSize, or whose search for their ends would scan more than
// maxStringScanWork bytes. Each section is capped on its own above, but a dynamic
// section may hold any number of string entries and each one copies a string out of
// the linked table, so the per-section caps alone do not bound the total; each entry
// also scans the table from its own offset, so an unterminated string is rescanned to
// the table's end once per entry. A section that cannot be read is left for the
// later read of it to report.
func checkDynamicStrings(file *elf.File, dynamic, strtab *elf.Section) error {
	entries, err := dynamic.Data()
	if err != nil {
		return nil
	}
	entrySize := 8
	if file.Class == elf.ELFCLASS64 {
		entrySize = 16
	}
	if len(entries)%entrySize != 0 {
		return nil
	}
	str, err := strtab.Data()
	if err != nil {
		return nil
	}
	total := 0
	scanned := 0
	for len(entries) > 0 {
		tag, value := dynEntry(file.ByteOrder, file.Class, entries)
		entries = entries[entrySize:]
		if !isStringDynTag(tag) {
			continue
		}
		var limitErr error
		total, scanned, limitErr = accountString(str, value, total, scanned)
		if limitErr != nil {
			return fmt.Errorf("%s: %w", dynamic.Name, limitErr)
		}
	}
	return nil
}

// dynEntry reads the tag and value of one dynamic entry of the object's class.
func dynEntry(order binary.ByteOrder, class elf.Class, entries []byte) (tag, value uint64) {
	if class == elf.ELFCLASS64 {
		return order.Uint64(entries[0:8]), order.Uint64(entries[8:16])
	}
	return uint64(order.Uint32(entries[0:4])), uint64(order.Uint32(entries[4:8]))
}

// accountString adds one string entry's copy length and scan work to the running
// totals and reports the limit the new totals exceed, if any.
func accountString(table []byte, offset uint64, total, scanned int) (int, int, error) {
	length, work := copiedStringLen(table, offset)
	scanned += work
	if scanned > maxStringScanWork {
		return 0, 0, errDynamicScanLimit
	}
	total += length
	if total > maxMetadataSize {
		return 0, 0, errDynamicStringsLimit
	}
	return total, scanned, nil
}

// stringAt returns the NUL-terminated string a dynamic string table holds at an
// offset, and whether it holds a terminated string there at all.
func stringAt(table []byte, offset uint64) (string, bool) {
	if offset >= uint64(len(table)) {
		return "", false
	}
	rest := table[offset:]
	before, _, ok := bytes.Cut(rest, []byte{0})
	if !ok {
		return "", false
	}
	return string(before), true
}

// copiedStringLen is the length of the string a read of the table at the given
// offset would copy, or zero when it would copy none, and the bytes the search for
// its terminator scanned, which runs to the table's end for an unterminated string.
func copiedStringLen(table []byte, offset uint64) (length, scanned int) {
	if offset >= uint64(len(table)) {
		return 0, 0
	}
	rest := table[offset:]
	if end := bytes.IndexByte(rest, 0); end >= 0 {
		return end, end + 1
	}
	return 0, len(rest)
}
