package deb

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// scanPackageStanzas validates the index and hands each stanza's retained fields to
// each func the moment the stanza ends. Decoding streams, so a large index costs one
// stanza rather than a second copy of every stanza before decoding starts.
func scanPackageStanzas(data []byte, each func(map[string]string) error) error {
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return errors.New("package index is malformed")
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 64*1024), MaxPackageLineSize)
	stanza := newPackageStanza()
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if err := emitStanza(stanza, each); err != nil {
				return err
			}
			stanza = newPackageStanza()
			continue
		}
		if err := stanza.readLine(line); err != nil {
			return err
		}
	}
	if err := packageScannerError(scanner); err != nil {
		return err
	}
	return emitStanza(stanza, each)
}

func packageScannerError(scanner *bufio.Scanner) error {
	err := scanner.Err()
	if err == nil {
		return nil
	}
	if errors.Is(err, bufio.ErrTooLong) {
		return fmt.Errorf("package index line exceeds %d bytes", MaxPackageLineSize)
	}
	return errors.New("package index is malformed")
}

func emitStanza(stanza *packageStanza, each func(map[string]string) error) error {
	if err := stanza.finish(); err != nil {
		return err
	}
	if !stanza.hasFields() {
		return nil
	}
	return each(stanza.fields)
}

type packageStanza struct {
	fields   map[string]string
	seen     map[string]struct{}
	current  string
	retained bool
	value    strings.Builder
	size     int
}

func newPackageStanza() *packageStanza {
	return &packageStanza{
		fields: make(map[string]string),
		seen:   make(map[string]struct{}),
	}
}

func (s *packageStanza) hasFields() bool {
	return len(s.seen) > 0
}

func (s *packageStanza) readLine(line string) error {
	if line[0] == ' ' || line[0] == '\t' {
		if s.current == "" {
			return errors.New("package index is malformed")
		}
		if !s.retained {
			return nil
		}
		return s.appendValue(strings.TrimSpace(line))
	}
	name, value, ok := strings.Cut(line, ":")
	if !ok || !validFieldName(name) {
		return errors.New("package index is malformed")
	}
	name = strings.ToLower(name)
	if _, duplicate := s.seen[name]; duplicate {
		return errors.New("package index is malformed")
	}
	if len(s.seen) >= MaxPackageFields {
		return fmt.Errorf("package index stanza exceeds %d fields", MaxPackageFields)
	}
	if err := s.finish(); err != nil {
		return err
	}
	s.seen[name] = struct{}{}
	s.current = name
	s.retained = retainedPackageField(name)
	if s.retained {
		return s.appendValue(strings.TrimSpace(value))
	}
	return nil
}

func (s *packageStanza) appendValue(value string) error {
	if value == "" {
		return nil
	}
	size := s.value.Len() + len(value)
	if s.value.Len() > 0 {
		size++
	}
	if size > MaxPackageFieldSize {
		return fmt.Errorf("package index field exceeds %d bytes", MaxPackageFieldSize)
	}
	if s.value.Len() > 0 {
		s.value.WriteByte(' ')
	}
	s.value.WriteString(value)
	return nil
}

func (s *packageStanza) finish() error {
	if s.current == "" {
		return nil
	}
	if s.retained {
		if s.size+s.value.Len() > MaxPackageStanzaSize {
			return fmt.Errorf("package index stanza exceeds %d bytes", MaxPackageStanzaSize)
		}
		s.size += s.value.Len()
		s.fields[s.current] = s.value.String()
	}
	s.current = ""
	s.retained = false
	s.value.Reset()
	return nil
}

func retainedPackageField(name string) bool {
	switch name {
	case "package", "source", "version", "architecture", "multi-arch", "filename", "size", "sha256",
		"pre-depends", "depends", "provides", "conflicts", "breaks", "replaces":
		return true
	}
	return false
}
