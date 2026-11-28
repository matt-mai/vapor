package deb

import (
	"strconv"
	"strings"
	"testing"
)

func stanzaIndex(count int) []byte {
	var data strings.Builder
	for range count {
		data.WriteString("Package: pkg\nVersion: 1.0\nArchitecture: all\n")
		data.WriteString("Filename: pool/main/p/pkg/pkg_1.0_all.deb\nSize: 1\nSHA256: ")
		data.WriteString(strings.Repeat("a", 64))
		data.WriteString("\n\n")
	}
	return []byte(data.String())
}

// An index may not turn its bounded bytes into an unbounded number of records: the
// decoded stanzas are capped while decoding, not after the whole index was retained.
func TestParsePackagesStanzaBound(t *testing.T) {
	index := Index{Component: "main", Architecture: "amd64"}
	visitNone := func(Package) error { return nil }
	budget := func() *RelationBudget {
		return NewRelationBudget(MaxPackageRelationSlots, MaxPackageRelationBytes)
	}
	if err := scanPackages(stanzaIndex(3), &index, "resolute", 2, budget(), visitNone); err == nil ||
		!strings.Contains(err.Error(), "exceeds 2 stanzas") {
		t.Fatalf("stanza bound error = %v", err)
	}
	var packages []Package
	err := scanPackages(stanzaIndex(2), &index, "resolute", 2, budget(), func(pkg Package) error {
		packages = append(packages, pkg)
		return nil
	})
	if err != nil || len(packages) != 2 {
		t.Fatalf("packages = %d, error = %v", len(packages), err)
	}
	// The bound counts decoded stanzas, not visited records, so a visitor that
	// retains nothing cannot turn a bounded index into an unbounded decode.
	if err := scanPackages(stanzaIndex(3), &index, "resolute", 2, budget(), visitNone); err == nil ||
		!strings.Contains(err.Error(), "exceeds 2 stanzas") {
		t.Fatalf("unretained stanza bound error = %v", err)
	}
}

// A stanza reaches the caller as soon as it ends, so an index is never held as a second
// copy of every stanza before decoding starts.
func TestScanPackageStanzasEmitsAsItGoes(t *testing.T) {
	var names []string
	err := scanPackageStanzas(stanzaIndex(3), func(fields map[string]string) error {
		names = append(names, fields["package"])
		return nil
	})
	if err != nil || len(names) != 3 {
		t.Fatalf("emitted %d stanzas, error = %v", len(names), err)
	}

	// A malformed record ends the decode, so the records after it are never emitted.
	duplicate := []byte("Package: dup\nPackage: dup\n\n")
	stanzaCount := 0
	err = scanPackageStanzas(append(stanzaIndex(2), duplicate...), func(map[string]string) error {
		stanzaCount++
		return nil
	})
	if err == nil || stanzaCount != 2 {
		t.Fatalf("emitted %d stanzas before the malformed one, error = %v", stanzaCount, err)
	}
}

// A relation field may not turn its bounded bytes into an unbounded number of
// retained expressions: the separator count is checked before the split
// allocates, so one charged record cannot retain one slot per comma. The probe
// stays a few KiB; the bound itself is what keeps a hostile 1 MiB field from
// allocating half a million slots.
func TestSplitRelationsBound(t *testing.T) {
	budget := NewRelationBudget(MaxPackageRelationSlots, MaxPackageRelationBytes)
	atBound := strings.Repeat("a,", MaxPackageRelations-1) + "a"
	expressions, err := splitRelations(atBound, budget)
	if err != nil || len(expressions) != MaxPackageRelations {
		t.Fatalf("expressions = %d, error = %v", len(expressions), err)
	}
	overBound := strings.Repeat("a,", MaxPackageRelations) + "a"
	if _, err := splitRelations(overBound, budget); err == nil ||
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("over-bound error = %v", err)
	}
}

// relationIndex builds minimal stanzas whose Depends field retains the given
// comma-separated expressions.
func relationIndex(depends ...string) []byte {
	var data strings.Builder
	for i, field := range depends {
		data.WriteString("Package: pkg")
		data.WriteString(strconv.Itoa(i))
		data.WriteString("\nVersion: 1.0\nArchitecture: all\n")
		data.WriteString("Filename: pool/main/p/pkg/pkg_1.0_all.deb\nSize: 1\nSHA256: ")
		data.WriteString(strings.Repeat("a", 64))
		if field != "" {
			data.WriteString("\nDepends: " + field)
		}
		data.WriteString("\n\n")
	}
	return []byte(data.String())
}

// The per-field relation cap bounds one record, but records multiply, so the
// aggregate slots a decode retains are budgeted cumulatively and charged before
// the split that allocates them. The probe stanzas are a few bytes each; the
// budget is what keeps a million charged records from retaining
// records-times-fields-times-entries slots.
func TestRelationBudgetBoundsAggregateSlotsAcrossStanzas(t *testing.T) {
	index := Index{Component: "main", Architecture: "amd64"}
	visitNone := func(Package) error { return nil }
	budget := NewRelationBudget(3, MaxPackageRelationBytes)
	// Two expressions per stanza cross the aggregate of three on the second
	// stanza, so the decode stops there instead of retaining both stanzas.
	err := scanPackages(relationIndex("a, b", "c, d"), &index, "resolute", MaxPackageStanzas, budget, visitNone)
	if err == nil || !strings.Contains(err.Error(), "exceed 3 expressions") {
		t.Fatalf("aggregate slot bound error = %v", err)
	}
	// The charge is cumulative across scans that share the budget: a fresh index
	// with a single expression is still refused because two were already charged.
	err = scanPackages(relationIndex("e"), &index, "resolute", MaxPackageStanzas, budget, visitNone)
	if err == nil || !strings.Contains(err.Error(), "exceed 3 expressions") {
		t.Fatalf("cumulative slot bound error = %v", err)
	}
	// A budget with room retains every record.
	var packages []Package
	err = scanPackages(relationIndex("a, b", "c, d"), &index, "resolute", MaxPackageStanzas,
		NewRelationBudget(4, MaxPackageRelationBytes), func(pkg Package) error {
			packages = append(packages, pkg)
			return nil
		})
	if err != nil || len(packages) != 2 || len(packages[1].Relations.Depends) != 2 {
		t.Fatalf("packages = %d, error = %v", len(packages), err)
	}
}

// Retained relation expressions share their field's backing string, so the
// aggregate retained bytes are budgeted alongside the slot count.
func TestRelationBudgetBoundsAggregateBytes(t *testing.T) {
	index := Index{Component: "main", Architecture: "amd64"}
	visitNone := func(Package) error { return nil }
	budget := NewRelationBudget(MaxPackageRelationSlots, 5)
	err := scanPackages(relationIndex("a, b", "c, d"), &index, "resolute", MaxPackageStanzas, budget, visitNone)
	if err == nil || !strings.Contains(err.Error(), "exceed 5 bytes") {
		t.Fatalf("aggregate byte bound error = %v", err)
	}
}
