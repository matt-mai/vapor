package catalogue

import (
	"fmt"
	"strings"
	"testing"
)

func TestLinkResolverStepLimit(t *testing.T) {
	resolver := &linkResolver{steps: maxLinkSteps}
	if _, err := resolver.walk(nil, "a", "link"); err == nil || !strings.Contains(err.Error(), "expansion limit") {
		t.Fatalf("error = %v", err)
	}
}

func TestLinkResolverExpandedPathLimit(t *testing.T) {
	long := strings.Repeat("x", MaxTreePathSize)
	resolver := &linkResolver{}
	if _, err := resolver.walk(nil, long, "link"); err != nil {
		t.Fatalf("boundary-length target should resolve: %v", err)
	}
	if _, err := resolver.walk([]string{"d"}, long, "d/link"); err == nil ||
		!strings.Contains(err.Error(), "maximum path size") {
		t.Fatalf("error = %v", err)
	}
}

func TestValidateLinksExpandedChainBounded(t *testing.T) {
	// "b" resolves to a path of exactly MaxTreePathSize; chaining one more
	// component onto it must fail instead of retaining an over-long stack.
	entries := map[string]Entry{
		"d":     {Path: "d", Kind: KindDir},
		"b":     {Path: "b", Kind: KindSymlink, Target: "d/" + strings.Repeat("x", MaxTreePathSize-2)},
		"chain": {Path: "chain", Kind: KindSymlink, Target: "b/c"},
	}
	err := validateLinks(entries)
	if err == nil || !strings.Contains(err.Error(), "maximum path size") {
		t.Fatalf("error = %v", err)
	}
}

func TestLinkResolverSharesResolvedStacksAcrossAliases(t *testing.T) {
	// The per-path limit bounds one resolved stack, but a fan of short
	// aliases must not retain a copy of the same long stack per alias:
	// the memoized result is shared. The stack stays small so the test
	// itself never allocates the aggregate it is proving is shared.
	const aliases = 128
	target := strings.Repeat("d/", 64) + "leaf"
	entries := map[string]Entry{
		"base":  {Path: "base", Kind: KindSymlink, Target: target},
		"trunc": {Path: "trunc", Kind: KindSymlink, Target: "base/.."},
	}
	for i := range aliases {
		name := fmt.Sprintf("alias%03d", i)
		entries[name] = Entry{Path: name, Kind: KindSymlink, Target: "base"}
	}
	resolver := &linkResolver{
		entries:  entries,
		resolved: make(map[string][]string),
		state:    make(map[string]uint8),
	}
	base, err := resolver.resolve("base")
	if err != nil {
		t.Fatalf("resolve base: %v", err)
	}
	if len(base) != 65 {
		t.Fatalf("base resolved to %d components, want 65", len(base))
	}
	for i := range aliases {
		name := fmt.Sprintf("alias%03d", i)
		resolved, err := resolver.resolve(name)
		if err != nil {
			t.Fatalf("resolve %s: %v", name, err)
		}
		if len(resolved) == 0 || &resolved[0] != &base[0] {
			t.Fatalf("%s retained its own copy of the resolved stack", name)
		}
	}
	// Expanding through the shared stack with ".." must not mutate it.
	if _, err := resolver.resolve("trunc"); err != nil {
		t.Fatalf("resolve trunc: %v", err)
	}
	if len(resolver.resolved["base"]) != len(base) || resolver.resolved["base"][len(base)-1] != "leaf" {
		t.Fatalf("shared resolved stack was mutated: %v", resolver.resolved["base"])
	}
}
