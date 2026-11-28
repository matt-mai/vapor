package resolver

// Candidates returns real package candidates ranked best first.
func (c *Catalog) Candidates(name string) []Candidate { return cloneCandidates(c.packages[name]) }

// Providers returns packages providing a virtual name, ranked best first.
func (c *Catalog) Providers(name string) []Candidate { return cloneCandidates(c.providers[name]) }

func cloneCandidates(candidates []*Candidate) []Candidate {
	if len(candidates) == 0 {
		return nil
	}
	cloned := make([]Candidate, len(candidates))
	for i, candidate := range candidates {
		cloned[i] = *candidate
	}
	return cloned
}
