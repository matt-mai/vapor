package closure

import (
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// maxMetadataSize is the uncompressed size a section Vapor reads may claim.
//
// An uncompressed section cannot grow past the file that holds it, but a compressed
// one is expanded to the size its header states, so a few kilobytes can ask for
// gigabytes. Exhausting memory ends the process, where a refused object is a reported
// failure. No image ships a name table or dynamic string table this large.
const maxMetadataSize = 8 << 20

// errMetadataLimit is the reason a section's claim is refused.
var errMetadataLimit = errors.New("compressed ELF metadata exceeds the size limit")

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

// table locates the section table of an ELF file header.
type table struct {
	class     elf.Class
	order     binary.ByteOrder
	offset    int64
	entsize   int
	count     int
	nameIndex int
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
		t.offset = int64(t.order.Uint32(header[32:]))
		t.entsize = int(t.order.Uint16(header[46:]))
		t.count = int(t.order.Uint16(header[48:]))
		t.nameIndex = int(t.order.Uint16(header[50:]))
	case elf.ELFCLASS64:
		t.offset = offsetOf(t.order.Uint64(header[40:]))
		t.entsize = int(t.order.Uint16(header[58:]))
		t.count = int(t.order.Uint16(header[60:]))
		t.nameIndex = int(t.order.Uint16(header[62:]))
	default:
		return table{}, false
	}
	return t, t.offset >= 0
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

// expansion refuses a compressed section whose header claims more than
// maxMetadataSize uncompressed bytes. An unreadable header is left for debug/elf to
// report.
func (t table) expansion(data io.ReaderAt, section rawSection) error {
	if section.flags&uint64(elf.SHF_COMPRESSED) == 0 {
		return nil
	}
	length := chdr64
	if t.class == elf.ELFCLASS32 {
		length = chdr32
	}
	record := make([]byte, length)
	if _, err := data.ReadAt(record, section.offset); err != nil {
		return nil
	}
	expanded := uint64(t.order.Uint32(record[4:]))
	if t.class == elf.ELFCLASS64 {
		expanded = t.order.Uint64(record[8:])
	}
	if expanded > maxMetadataSize {
		return errMetadataLimit
	}
	return nil
}

// checkNameTableExpansion refuses an object whose section name table claims more than
// maxMetadataSize uncompressed bytes. debug/elf expands that table while parsing, so
// the claim is read from the raw section header: once the parsed file exists, the
// expansion has already happened.
func checkNameTableExpansion(data io.ReaderAt) error {
	t, ok := readTable(data)
	if !ok || t.offset == 0 {
		return nil
	}
	// An extended count keeps the real section count, and an extended name index the
	// real index, in section 0. Reading those would mean a second section-header
	// parser for an object that is untrusted anyway, and an image object with 0xff00
	// sections is not something the check has to support, so the form is refused.
	if t.count == 0 || t.nameIndex == int(elf.SHN_XINDEX) {
		return errors.New("ELF section table uses an extended section count or name index")
	}
	if t.nameIndex == 0 || t.nameIndex >= t.count {
		return nil
	}
	section, ok := t.section(data, t.nameIndex)
	if !ok {
		return nil
	}
	return t.expansion(data, section)
}

// checkDynamicExpansion refuses an object whose dynamic section, or the string table
// it links to, claims more than maxMetadataSize uncompressed bytes. Parsing reads
// neither, so this runs on the parsed file and covers every later read of them.
func checkDynamicExpansion(file *elf.File) error {
	dynamic := file.SectionByType(elf.SHT_DYNAMIC)
	if dynamic == nil {
		return nil
	}
	sections := []*elf.Section{dynamic}
	if dynamic.Link != 0 && int(dynamic.Link) < len(file.Sections) {
		sections = append(sections, file.Sections[dynamic.Link])
	}
	for _, section := range sections {
		if section.Flags&elf.SHF_COMPRESSED != 0 && section.Size > maxMetadataSize {
			return fmt.Errorf("%s: %w", section.Name, errMetadataLimit)
		}
	}
	return nil
}
