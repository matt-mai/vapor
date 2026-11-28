package catalogue

import (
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
