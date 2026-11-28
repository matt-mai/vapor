package resolver

import (
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/distro/deb"
)

func capPackage(name string, provides ...string) deb.Package {
	return deb.Package{
		Name: name, Version: "1.0", Architecture: "amd64",
		Origin:    deb.PackageOrigin{Suite: "resolute", Component: "main"},
		Filename:  "pool/main/" + name + "_1.0_amd64.deb",
		SHA256:    strings.Repeat("a", 64),
		Relations: deb.Relations{Provides: provides},
	}
}

func capIndex(packages ...deb.Package) []Index {
	return []Index{{Repository: "mirror", Platform: "linux/amd64", Architecture: "amd64", Packages: packages}}
}

// The catalog's own retention must be bounded: a decode bounded by bytes still lets a
// hostile index become an unbounded number of candidates once every stanza is copied
// into the provider index.
func TestCatalogCandidateBound(t *testing.T) {
	limits := catalogLimits{candidates: 2, providers: 10}
	if _, err := newCatalog(capIndex(capPackage("aa"), capPackage("bb")), nil, limits); err != nil {
		t.Fatalf("two candidates: %v", err)
	}
	_, err := newCatalog(capIndex(capPackage("aa"), capPackage("bb"), capPackage("cc")), nil, limits)
	if err == nil || !strings.Contains(err.Error(), "exceed 2 candidates") {
		t.Fatalf("candidate bound error = %v", err)
	}
}

// The candidate cap is charged as each record is admitted, not after a whole
// index's candidates were allocated, so the cap fires at the record that crosses
// it — before that record is decoded — and spans indexes.
func TestCatalogCandidateBoundChargedDuringInsertion(t *testing.T) {
	// The third record is malformed; the cap must still win because it is charged
	// before the record is decoded and inserted.
	bad := capPackage("cc")
	bad.Version = "!!"
	_, err := newCatalog(capIndex(capPackage("aa"), capPackage("bb"), bad), nil,
		catalogLimits{candidates: 2, providers: 10})
	if err == nil || !strings.Contains(err.Error(), "exceed 2 candidates") {
		t.Fatalf("candidate bound error = %v, want the cap to fire during insertion", err)
	}
	// The first candidate of the second index crosses the cap.
	first, second := capIndex(capPackage("aa"), capPackage("bb")), capIndex(capPackage("cc"), capPackage("dd"))
	_, err = newCatalog([]Index{first[0], second[0]}, nil, catalogLimits{candidates: 3, providers: 10})
	if err == nil || !strings.Contains(err.Error(), "exceed 3 candidates") {
		t.Fatalf("candidate bound error = %v, want the cap to span indexes", err)
	}
}

// Provider edges are counted as they are added, so a candidate set that stays under
// the candidate bound cannot multiply into an unbounded virtual-name index.
func TestCatalogProviderBound(t *testing.T) {
	limits := catalogLimits{candidates: 10, providers: 2}
	if _, err := newCatalog(capIndex(capPackage("aa", "v1", "v2")), nil, limits); err != nil {
		t.Fatalf("two provide edges: %v", err)
	}
	_, err := newCatalog(capIndex(capPackage("aa", "v1", "v2"), capPackage("bb", "v3")), nil, limits)
	if err == nil || !strings.Contains(err.Error(), "exceed 2 virtual providers") {
		t.Fatalf("provider bound error = %v", err)
	}
	// A repeated provide is one edge, not one per occurrence.
	if _, err := newCatalog(capIndex(capPackage("aa", "v1", "v1")), nil, catalogLimits{candidates: 10, providers: 1}); err != nil {
		t.Fatalf("duplicate provide counted twice: %v", err)
	}
}

// Candidates and Providers are copies, so a caller cannot mutate the catalog's
// retained records through them. That is what lets the catalog store references.
func TestCatalogAccessorsCopy(t *testing.T) {
	catalog, err := NewCatalog(capIndex(capPackage("aa", "virtual")), nil)
	if err != nil {
		t.Fatal(err)
	}
	candidates := catalog.Candidates("aa")
	candidates[0].Version = "9.9"
	candidates[0].Depends = append(candidates[0].Depends, deb.RelationClause{{Name: "x"}})
	providers := catalog.Providers("virtual")
	providers[0].Version = "9.9"
	if got := catalog.Candidates("aa")[0]; got.Version != "1.0" || len(got.Depends) != 0 {
		t.Fatalf("candidate mutated through the accessor: %+v", got)
	}
	if got := catalog.Providers("virtual")[0]; got.Version != "1.0" {
		t.Fatalf("provider mutated through the accessor: %+v", got)
	}
}

func TestCatalogAccessorsEmpty(t *testing.T) {
	catalog, err := NewCatalog(capIndex(capPackage("aa")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if catalog.Candidates("unknown") != nil || catalog.Providers("unknown") != nil {
		t.Fatal("unknown name returned candidates")
	}
}
