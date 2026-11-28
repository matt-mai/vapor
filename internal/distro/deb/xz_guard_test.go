package deb_test

import (
	"bytes"
	"runtime"
	"strings"
	"testing"

	"github.com/ulikunitz/xz"

	"github.com/matt-mai/vapor/internal/distro/deb"
)

// allocatedDuring measures total allocation while fn runs, so a test can prove
// that a dictionary a payload declares was never allocated.
func allocatedDuring(fn func()) uint64 {
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// bigDictionaryXZ compresses content with a dictionary larger than the decoder
// limit. The library treats ReaderConfig.DictCap as a floor, so a payload built
// this way used to raise the decoder's allocation to whatever it declared.
func bigDictionaryXZ(t *testing.T, content []byte) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer, err := xz.WriterConfig{DictCap: 128 << 20}.NewWriter(&buffer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

func TestVerifyIndexRejectsADictionaryOverTheLimit(t *testing.T) {
	content := []byte("Package: demo\nVersion: 1.0\n")
	compressed := bigDictionaryXZ(t, content)
	sum, size := sha256Of(compressed)
	index := &deb.Index{Format: deb.IndexFormatXZ, SHA256: sum, Size: size}
	var err error
	allocated := allocatedDuring(func() {
		_, err = deb.VerifyIndex(index, compressed)
	})
	if err == nil || !strings.Contains(err.Error(), "dictionary") {
		t.Fatalf("error = %v, want a dictionary rejection", err)
	}
	// The payload declares a 128 MiB dictionary. Rejected before a decoder
	// exists, so that allocation must never happen through Vapor.
	if allocated > 16<<20 {
		t.Fatalf("VerifyIndex allocated %d MiB for a payload declaring a 128 MiB dictionary", allocated>>20)
	}
}

func TestMemberReaderRejectsADictionaryOverTheLimit(t *testing.T) {
	payload := bigDictionaryXZ(t, bytes.Repeat([]byte("control\n"), 1024))
	archive := (&debBuilder{}).
		add("debian-binary", []byte("2.0\n")).
		add("control.tar.xz", payload).
		add("data.tar.xz", payload).
		bytes()
	var err error
	allocated := allocatedDuring(func() {
		_, err = deb.DecodeArchive(archive)
	})
	if err == nil || !strings.Contains(err.Error(), "dictionary") {
		t.Fatalf("error = %v, want a dictionary rejection", err)
	}
	if allocated > 16<<20 {
		t.Fatalf("DecodeArchive allocated %d MiB for members declaring a 128 MiB dictionary", allocated>>20)
	}
}
