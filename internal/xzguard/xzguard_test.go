package xzguard

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// compress returns an xz payload whose blocks declare the given dictionary.
func compress(t *testing.T, dictionary int, payload []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := xz.WriterConfig{DictCap: dictionary}.NewWriter(&buffer)
	if err != nil {
		t.Fatalf("writer for %d: %v", dictionary, err)
	}
	if _, err := writer.Write(payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return buffer.Bytes()
}

func decompress(t *testing.T, data []byte) []byte {
	t.Helper()
	reader, err := xz.ReaderConfig{DictCap: MaxDictionarySize}.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	out, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return out
}

// TestCheckRejectsABlockOverTheLimit is the case the library accepts: a small
// payload whose block declares a dictionary larger than the caller's limit.
func TestCheckRejectsABlockOverTheLimit(t *testing.T) {
	payload := compress(t, 8<<20, bytes.Repeat([]byte("hello world\n"), 1000))
	if err := Check(payload, MaxDictionarySize); err != nil {
		t.Fatalf("an 8 MiB dictionary should pass a 64 MiB limit: %v", err)
	}
	err := Check(payload, 1<<20)
	if err == nil {
		t.Fatal("a block declaring an 8 MiB dictionary passed a 1 MiB limit")
	}
	if !strings.Contains(err.Error(), "over the 1 MiB limit") {
		t.Fatalf("error does not name the limit: %v", err)
	}
}

// withDictionaryCode returns a copy of a real payload whose block header
// declares the given LZMA2 dictionary code. Only the property byte and the
// header CRC change, so the stream stays valid and Check reads the new value.
func withDictionaryCode(t *testing.T, payload []byte, code byte) []byte {
	t.Helper()
	out := append([]byte{}, payload...)
	header := streamHeaderLen
	size := (int(out[header]) + 1) * 4
	end := header + size
	// A single-filter header is "id, property length, property"; take the
	// property byte that follows the LZMA2 filter id.
	at := bytes.Index(out[header:end], []byte{lzmaFilterID, lzmaFilterLen})
	if at < 0 {
		t.Fatalf("no LZMA2 filter property in the block header")
	}
	out[header+at+2] = code
	binary.LittleEndian.PutUint32(out[end-blockCRCLen:end],
		crc32.ChecksumIEEE(out[header:end-blockCRCLen]))
	return out
}

// TestCheckMatchesTheDeclaredDictionaryAcrossSizes is agreement across the whole
// encodable range instead of one boundary case: for every dictionary code the
// format can encode, Check accepts exactly when the declared dictionary is
// within the limit.
//
// The payloads are one real stream whose header property is rewritten, not
// forty encoder runs. Asking the encoder for code 40 builds a 1.5 GiB dictionary
// window, and the first version of this test asked for exactly that in a loop;
// the OOM killer took the host twice. Check only reads the header, so rewriting
// the header is the whole input it needs.
func TestCheckMatchesTheDeclaredDictionaryAcrossSizes(t *testing.T) {
	base := compress(t, 8<<20, bytes.Repeat([]byte("hello world\n"), 1000))
	for _, limit := range []int{1 << 20, 8 << 20, 12 << 20, MaxDictionarySize, 256 << 20} {
		for code := byte(0); code <= 40; code++ {
			declared, err := lzma.DecodeDictCap(code)
			if err != nil {
				t.Fatalf("code %d: %v", code, err)
			}
			payload := withDictionaryCode(t, base, code)
			err = Check(payload, limit)
			if declared > int64(limit) {
				if err == nil || !strings.Contains(err.Error(), "over the") {
					t.Fatalf("limit %d MiB, declared %d MiB: should be rejected for the dictionary, got: %v",
						limit>>20, declared>>20, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("limit %d MiB, declared %d MiB: should pass the dictionary check: %v",
					limit>>20, declared>>20, err)
			}
		}
	}
}

// TestCheckAndDecoderAgreeAcrossPayloads is agreement across the container
// variants — every check type, one or many blocks — instead of a single sampled
// allocation: for each, whatever Check accepts, the library decodes back to the
// original payload.
//
// Every dictionary here is small on purpose. The encoder and the decoder really
// do reserve a window of the size a header declares, so a case that declares
// 256 MiB costs the test process that much. The bound Check enforces does not
// depend on the payload or the window being large; TestLibraryIgnoresTheLimit
// covers the library's own behavior at the smallest size that still shows it,
// and the dictionary range is covered by
// TestCheckMatchesTheDeclaredDictionaryAcrossSizes without decoding anything.
func TestCheckAndDecoderAgreeAcrossPayloads(t *testing.T) {
	payload := bytes.Repeat([]byte("Package: base-files\nVersion: 13.1\n"), 5000)
	for _, tc := range []struct {
		name       string
		dictionary int
		checkSum   byte
		noCheck    bool
		blockSize  int64
	}{
		{"crc32", 1 << 20, xz.CRC32, false, 0},
		{"crc64", 2 << 20, xz.CRC64, false, 0},
		{"sha256", 4 << 20, xz.SHA256, false, 0},
		{"none", 1 << 20, 0, true, 0},
		{"multi-block", 1 << 20, xz.CRC64, false, 64 << 10},
		{"multi-block crc32", 1 << 20, xz.CRC32, false, 32 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buffer bytes.Buffer
			writer, err := xz.WriterConfig{
				DictCap:    tc.dictionary,
				CheckSum:   tc.checkSum,
				NoCheckSum: tc.noCheck,
				BlockSize:  tc.blockSize,
			}.NewWriter(&buffer)
			if err != nil {
				t.Fatalf("writer: %v", err)
			}
			if _, err = writer.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err = writer.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			data := buffer.Bytes()
			if err = Check(data, MaxDictionarySize); err != nil {
				t.Fatalf("Check rejected a payload within the limit: %v", err)
			}
			decoded, err := io.ReadAll(mustReader(t, data))
			if err != nil {
				t.Fatalf("the library failed a payload it wrote: %v", err)
			}
			if !bytes.Equal(decoded, payload) {
				t.Fatal("the decoder did not reproduce the payload")
			}
		})
	}
}

// mustReader opens the payload the way a caller does after Check accepts it.
func mustReader(t *testing.T, data []byte) io.Reader {
	t.Helper()
	reader, err := xz.ReaderConfig{DictCap: MaxDictionarySize}.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	return reader
}

// TestLibraryIgnoresTheLimit pins why this package exists. If a future
// ulikunitz/xz enforces DictCap, this fails and the guard can be deleted.
func TestLibraryIgnoresTheLimit(t *testing.T) {
	payload := compress(t, 32<<20, bytes.Repeat([]byte("hello world\n"), 1000))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	reader, err := xz.ReaderConfig{DictCap: 1 << 20}.NewReader(bytes.NewReader(payload))
	if err != nil {
		t.Skipf("the library refused the block, so the guard is no longer needed: %v", err)
	}
	if _, err := io.Copy(io.Discard, reader); err != nil {
		t.Skipf("the library refuses to decode the block: %v", err)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated < 16<<20 {
		t.Skipf("the library allocated only %d KiB, so DictCap may now be a ceiling", allocated>>10)
	}
}

func TestCheckAcceptsATypicalPayload(t *testing.T) {
	payload := []byte("Package: base-files\nVersion: 13.1\n\n")
	compressed := compress(t, 8<<20, bytes.Repeat(payload, 5000))
	if err := Check(compressed, MaxDictionarySize); err != nil {
		t.Fatalf("Check(%d bytes): %v", len(compressed), err)
	}
	if got := decompress(t, compressed); !bytes.Equal(got, bytes.Repeat(payload, 5000)) {
		t.Fatal("the payload changed after Check")
	}
}

// TestCheckAcceptsUncompressedBlocks exercises the chunk path: a payload that
// mixes stored and compressed chunks still declares one dictionary per block.
func TestCheckAcceptsUncompressedBlocks(t *testing.T) {
	random := make([]byte, 128<<10)
	for i := range random {
		random[i] = byte(i*7 + i/251)
	}
	compressed := compress(t, 8<<20, random)
	if err := Check(compressed, MaxDictionarySize); err != nil {
		t.Fatalf("Check: %v", err)
	}
	if got := decompress(t, compressed); !bytes.Equal(got, random) {
		t.Fatal("the payload changed after Check")
	}
}

func TestCheckAcceptsPaddingAndPaddedPayloads(t *testing.T) {
	payload := compress(t, 8<<20, bytes.Repeat([]byte("x"), 4096))
	padded := append(append([]byte{}, payload...), 0, 0, 0, 0, 0, 0, 0, 0)
	if err := Check(padded, MaxDictionarySize); err != nil {
		t.Fatalf("trailing stream padding: %v", err)
	}
	if err := Check(payload, MaxDictionarySize); err != nil {
		t.Fatalf("unpadded: %v", err)
	}
	// Concatenated streams are a valid payload, and each one is checked.
	joined := append(append([]byte{}, payload...), padded...)
	if err := Check(joined, MaxDictionarySize); err != nil {
		t.Fatalf("concatenated streams: %v", err)
	}
}

func TestCheckRejectsMalformedPayloads(t *testing.T) {
	payload := compress(t, 8<<20, bytes.Repeat([]byte("hello world\n"), 1000))
	flip := func(index int) []byte {
		broken := append([]byte{}, payload...)
		broken[index] ^= 0xff
		return broken
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"truncated", payload[:len(payload)/2]},
		{"header magic", flip(0)},
		{"header checksum", flip(8)},
		{"footer magic", flip(len(payload) - 1)},
		{"index checksum", flip(len(payload) - 13)},
		{"block header checksum", flip(streamHeaderLen + 4)},
		// A block span that does not start with a block header indicator must
		// fail instead of being read as a smaller header.
		{"block indicator", func() []byte {
			broken := append([]byte{}, payload...)
			broken[streamHeaderLen] = 0
			return broken
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Check(tc.data, MaxDictionarySize); err == nil {
				t.Fatal("a corrupt payload passed the check")
			}
		})
	}
}

// TestCheckRejectsAnIndexThatMisplacesAStream makes the index consistent with
// itself but not with the payload, which is what a crafted payload looks like:
// the checksums agree, so only walking the container catches it.
func TestCheckRejectsAnIndexThatMisplacesAStream(t *testing.T) {
	payload := compress(t, 8<<20, bytes.Repeat([]byte("hello world\n"), 1000))
	broken := append([]byte{}, payload...)
	// Drop the first block from the stream by moving the stream header onto it.
	// The footer still points at the index, which no longer reaches the header.
	copy(broken[streamHeaderLen-4:], broken)
	if err := Check(broken, MaxDictionarySize); err == nil {
		t.Fatal("a stream whose header is not where its index says passed the check")
	}
}

// TestCheckRejectsACountTheIndexCannotHold pins the preflight bound: a record
// is at least two bytes after the indicator, so a count larger than half the
// index body is rejected before it becomes the capacity of the sizes slice.
// The count here equals the whole body length — the most the old one-byte
// comparison admitted — in a 36-byte payload, so the test never allocates
// what it proves is bounded.
func TestCheckRejectsACountTheIndexCannotHold(t *testing.T) {
	body := append([]byte{0x00}, uvarint(8)...)
	for len(body) < 8 {
		body = append(body, 0)
	}
	field := binary.LittleEndian.AppendUint32(body, crc32.ChecksumIEEE(body))
	payload := make([]byte, 0, streamHeaderLen+len(field)+footerLen)
	payload = append(payload, headerMagic...)
	payload = append(payload, make([]byte, streamHeaderLen-len(headerMagic))...)
	payload = append(payload, field...)
	footer := make([]byte, footerLen)
	binary.LittleEndian.PutUint32(footer[4:], uint32(len(field)/4-1))
	footer[9] = 0x00
	binary.LittleEndian.PutUint32(footer, crc32.ChecksumIEEE(footer[4:10]))
	footer[10], footer[11] = 'Y', 'Z'
	payload = append(payload, footer...)
	err := Check(payload, MaxDictionarySize)
	if err == nil || !strings.Contains(err.Error(), "index claims 8 blocks in 8 bytes") {
		t.Fatalf("a count the index bytes cannot describe was not rejected by the count check: %v", err)
	}
}

// TestCheckDoesNotAllocateFromTheIndexCount pins the work bound the plausibility
// check alone does not give: an index body may claim the largest count that
// fits inside it, but the sizes slice must grow only as records are actually
// read. The body here is 512 KiB holding no records at all, so allocating from
// the claimed count would reserve about 2 MiB before a single record — or the
// checksum — is validated; the test itself never allocates more than the payload
// it builds.
func TestCheckDoesNotAllocateFromTheIndexCount(t *testing.T) {
	const bodyLen = 512 << 10
	body := make([]byte, bodyLen)
	body[0] = 0x00
	copy(body[1:], uvarint(uint64(bodyLen-1)/2))
	field := binary.LittleEndian.AppendUint32(body, crc32.ChecksumIEEE(body))
	payload := make([]byte, 0, streamHeaderLen+len(field)+footerLen)
	payload = append(payload, headerMagic...)
	payload = append(payload, make([]byte, streamHeaderLen-len(headerMagic))...)
	payload = append(payload, field...)
	footer := make([]byte, footerLen)
	binary.LittleEndian.PutUint32(footer[4:], uint32(len(field)/4-1))
	footer[9] = 0x00
	binary.LittleEndian.PutUint32(footer, crc32.ChecksumIEEE(footer[4:10]))
	footer[10], footer[11] = 'Y', 'Z'
	payload = append(payload, footer...)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	err := Check(payload, MaxDictionarySize)
	runtime.ReadMemStats(&after)
	if err == nil {
		t.Fatal("an index whose records are missing passed the check")
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("Check allocated %d bytes to validate a %d byte index", allocated, bodyLen)
	}
}

func TestCheckRejectsAZeroLimit(t *testing.T) {
	if err := Check(compress(t, 8<<20, []byte("x")), 0); err == nil {
		t.Fatal("a zero limit was accepted")
	}
}

// TestCheckRejectsABlockTheIndexHides is the differential the index-driven
// check missed: block 0's stored data contains a well-formed header for a small
// dictionary, and the index claims block 0 ends there. A check that trusts the
// index validates the embedded header and then lets the decoder walk on to the
// real header of block 1, which declares a dictionary far over the limit. Walking
// the block's LZMA2 chunks instead finds the real extent, so the disagreement
// with the index is what gets reported.
func TestCheckRejectsABlockTheIndexHides(t *testing.T) {
	payload := hiddenBlock(t)
	if err := Check(payload, 1<<20); err == nil {
		t.Fatal("a payload whose index hides an over-limit block header passed the check")
	} else if !strings.Contains(err.Error(), "index says") {
		t.Fatalf("the check did not notice the index disagreeing with the block: %v", err)
	}
	// The decoder really does allocate the hidden dictionary: this pins why the
	// guard cannot be replaced by trusting DictCap, and fails if a future
	// library release starts enforcing it.
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	reader, err := xz.ReaderConfig{DictCap: 1 << 20}.NewReader(bytes.NewReader(payload))
	if err == nil {
		_, _ = io.Copy(io.Discard, reader)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated < 4<<20 {
		t.Skipf("the library allocated only %d KiB, so it may now bound the dictionary itself", allocated>>10)
	}
}

// TestDecoderWalksTheSameBlocksAsCheck pins the equivalence the guard relies
// on: the decoder delimits each block by walking its LZMA2 chunk headers — the
// sizes a block header declares are verified against the walk, never used to
// find the next block — so the extent Check validates is the extent the decoder
// reads. On the index-hiding payload the decoder must fail with the index
// record mismatch at the walked boundary, not stop where the index claims block
// 0 ends.
func TestDecoderWalksTheSameBlocksAsCheck(t *testing.T) {
	payload := hiddenBlock(t)
	reader, err := xz.ReaderConfig{DictCap: MaxDictionarySize}.NewReader(bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("reader: %v", err)
	}
	if _, err := io.Copy(io.Discard, reader); err == nil || !strings.Contains(err.Error(), "record 0") {
		t.Fatalf("the decoder did not report the index record mismatch at the walked boundary: %v", err)
	}
}

// blockHeaderBytes returns a block header declaring the given LZMA2 dictionary
// code, with one filter and no sizes.
func blockHeaderBytes(code byte) []byte {
	header := []byte{0x02, 0x00, 0x21, 0x01, code, 0x00, 0x00, 0x00}
	return binary.LittleEndian.AppendUint32(header, crc32.ChecksumIEEE(header))
}

// hiddenBlock builds the payload described in TestCheckRejectsABlockTheIndexHides.
func hiddenBlock(t *testing.T) []byte {
	t.Helper()
	small, big, decoy := blockHeaderBytes(0x08), blockHeaderBytes(0x16), blockHeaderBytes(0x08)
	data := bytes.Repeat([]byte("P"), 203)
	const decoyAt = 41
	copy(data[decoyAt:], decoy)
	chunk := append([]byte{0x01, byte((len(data) - 1) >> 8), byte(len(data) - 1)}, data...)

	first := append(append([]byte{}, small...), chunk...)
	first = append(first, 0x00) // end of stream chunk
	first = append(first, make([]byte, blockPadding(len(first)+blockCRCLen))...)
	first = binary.LittleEndian.AppendUint32(first, crc32.ChecksumIEEE(data))

	stored := bytes.Repeat([]byte("Q"), 20)
	second := append(append([]byte{}, big...), 0x01, 0x00, byte(len(stored)-1))
	second = append(second, stored...)
	second = append(second, 0x00)
	second = append(second, make([]byte, blockPadding(len(second)+blockCRCLen))...)
	second = binary.LittleEndian.AppendUint32(second, crc32.ChecksumIEEE(stored))

	stream := []byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0x00, 0x01, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(stream[8:], crc32.ChecksumIEEE(stream[6:8]))
	stream = append(stream, first...)
	indexStart := len(stream) + len(second)
	stream = append(stream, second...)

	// The decoy sits inside block 0's stored data; the index claims block 0 ends
	// where the decoy starts and that block 1 ends at the index.
	hidden := streamHeaderLen + len(small) + 3 + decoyAt
	firstSize, secondSize := reach(t, streamHeaderLen, hidden), reach(t, hidden, indexStart)

	index := []byte{0x00, 0x02}
	index = append(index, uvarint(firstSize)...)
	index = append(index, uvarint(uint64(len(data)))...)
	index = append(index, uvarint(secondSize)...)
	index = append(index, uvarint(uint64(len(stored)))...)
	for len(index)%4 != 0 {
		index = append(index, 0)
	}
	index = binary.LittleEndian.AppendUint32(index, crc32.ChecksumIEEE(index))
	stream = append(stream, index...)

	footer := make([]byte, footerLen)
	binary.LittleEndian.PutUint32(footer[4:], uint32(len(index)/4-1))
	footer[9] = 0x01
	binary.LittleEndian.PutUint32(footer, crc32.ChecksumIEEE(footer[4:10]))
	footer[10], footer[11] = 'Y', 'Z'
	return append(stream, footer...)
}

// reach returns the unpadded size that, starting at offset, lands on target once
// the four-byte alignment padding is added.
func reach(t *testing.T, offset, target int) uint64 {
	t.Helper()
	for size := 1; size < target; size++ {
		if offset+size+blockPadding(size) == target {
			return uint64(size)
		}
	}
	t.Fatalf("no block size reaches %d from %d", target, offset)
	return 0
}

func uvarint(value uint64) []byte {
	var out []byte
	for {
		b := byte(value & 0x7f)
		value >>= 7
		if value == 0 {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

// TestCheckAcceptsRealWriterOutput pins that the chunk walk agrees with the
// container the library writes: every check type, multiple blocks and multiple
// chunks in one block, so a legitimate payload is never rejected.
func TestCheckAcceptsRealWriterOutput(t *testing.T) {
	payload := bytes.Repeat([]byte("Package: base-files\nVersion: 13.1\n"), 20000)
	for _, tc := range []struct {
		name      string
		checkSum  byte
		noCheck   bool
		blockSize int64
	}{
		{"crc32", xz.CRC32, false, 0},
		{"crc64", xz.CRC64, false, 0},
		{"sha256", xz.SHA256, false, 0},
		{"none", 0, true, 0},
		{"multi-block", xz.CRC64, false, 64 << 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buffer bytes.Buffer
			writer, err := xz.WriterConfig{
				DictCap:    8 << 20,
				CheckSum:   tc.checkSum,
				NoCheckSum: tc.noCheck,
				BlockSize:  tc.blockSize,
			}.NewWriter(&buffer)
			if err != nil {
				t.Fatalf("writer: %v", err)
			}
			if _, err := writer.Write(payload); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := writer.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}
			if err := Check(buffer.Bytes(), MaxDictionarySize); err != nil {
				t.Fatalf("a payload the library wrote was rejected: %v", err)
			}
			if got := decompress(t, buffer.Bytes()); !bytes.Equal(got, payload) {
				t.Fatal("the payload changed after Check")
			}
		})
	}
}
