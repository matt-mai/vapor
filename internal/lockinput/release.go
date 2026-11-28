package lockinput

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"path"

	"github.com/matt-mai/vapor/internal/distro"
	"github.com/matt-mai/vapor/internal/distro/deb"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

func acquireRepository(ctx context.Context, request *Request, state *repository,
	budget *acquisitionBudget) error {
	fetcher, err := request.Repository(state.record.URL, state.restricted)
	if err != nil {
		return err
	}
	release, raw, err := loadRelease(ctx, request, state, fetcher)
	if err != nil {
		return err
	}
	digestBytes := sha256.Sum256(raw)
	digest := hex.EncodeToString(digestBytes[:])
	if err := request.Cache.Store(bytes.NewReader(raw), digest, int64(len(raw))); err != nil {
		return err
	}
	state.record.Release = lock.RepositoryRelease{
		Format: release.Format, Path: path.Join("dists", state.record.Suite, "InRelease"),
		SHA256: digest, Size: int64(len(raw)), Signers: release.Signers,
	}
	if release.Metadata.ValidUntil != "" {
		validUntil := release.Metadata.ValidUntil
		state.record.Release.ValidUntil = &validUntil
	}
	return acquireIndexes(ctx, request, state, &release.Metadata, fetcher, budget)
}

func loadRelease(ctx context.Context, request *Request, state *repository,
	fetcher Fetcher) (*deb.VerifiedRelease, []byte, error) {
	raw, err := fetchBytes(ctx, fetcher, path.Join("dists", state.record.Suite, "InRelease"), deb.MaxReleaseSize)
	if err != nil {
		return nil, nil, fmt.Errorf("repository %q: %w", state.record.Name, err)
	}
	release, err := deb.VerifyInRelease(raw, state.keys, deb.VerifyOptions{Policy: deb.EnforceExpiry})
	if err != nil {
		return nil, nil, fmt.Errorf("repository %q: %w", state.record.Name, err)
	}
	policy := distro.RepositoryPolicy{Provider: request.Provider, Repositories: request.Spec.Contents.Repositories}
	expected := policy.ReleaseMatching(state.record.Name)
	expected.Suite, expected.Architecture = state.record.Suite, state.record.Architecture
	expected.Components = append(expected.Components, state.components...)
	if err := deb.CheckReleaseIdentity(&release.Metadata, expected); err != nil {
		return nil, nil, fmt.Errorf("repository %q: %w", state.record.Name, err)
	}
	freshness := deb.FreshnessIfPresent
	if specRepository := declaredRepository(request.Spec, state.record.Name); specRepository != nil &&
		specRepository.Freshness.ValidUntil != nil {
		freshness = deb.FreshnessPolicy(*specRepository.Freshness.ValidUntil)
	}
	if err := deb.CheckFreshness(&release.Metadata, freshness, request.Now); err != nil {
		return nil, nil, fmt.Errorf("repository %q: %w", state.record.Name, err)
	}
	return release, raw, nil
}

// maxAcquiredPackages bounds the aggregate package records acquisition retains for
// one platform across every index it decodes. The resolver charges the same order of
// bound on the platform's catalog, so acquisition refuses a hostile set of indexes at
// the cap instead of retaining every parsed index before the resolver's budget applies.
const maxAcquiredPackages = 1000000

// acquisitionBudget charges retained package records and relation retention per
// platform, so aggregate retention during acquisition stays bounded while indexes
// are decoded rather than after they were all retained. The record limit is a field
// so a test can reach the bound without a million-record index.
type acquisitionBudget struct {
	limit     int
	retained  map[string]int
	relations map[string]*deb.RelationBudget
}

func newAcquisitionBudget() *acquisitionBudget {
	return &acquisitionBudget{
		limit:     maxAcquiredPackages,
		retained:  make(map[string]int),
		relations: make(map[string]*deb.RelationBudget),
	}
}

// charge records one retained record for the platform and refuses it once the
// platform's aggregate exceeds the bound. It runs before the record is inserted.
func (b *acquisitionBudget) charge(platform string) error {
	b.retained[platform]++
	if b.retained[platform] > b.limit {
		return fmt.Errorf("acquired package indexes exceed %d records for platform %q", b.limit, platform)
	}
	return nil
}

// relationsFor returns the platform's relation budget, creating it at the default
// bound on first use. One budget spans every index acquired for the platform, so
// retained relation slots and bytes are charged cumulatively across indexes —
// before each field is split — instead of per record alone.
func (b *acquisitionBudget) relationsFor(platform string) *deb.RelationBudget {
	if b.relations == nil {
		b.relations = make(map[string]*deb.RelationBudget)
	}
	budget, ok := b.relations[platform]
	if !ok {
		budget = deb.NewRelationBudget(deb.MaxPackageRelationSlots, deb.MaxPackageRelationBytes)
		b.relations[platform] = budget
	}
	return budget
}

func acquireIndexes(ctx context.Context, request *Request, state *repository, release *deb.Release,
	fetcher Fetcher, budget *acquisitionBudget) error {
	fetcher = prefixFetcher{Fetcher: fetcher, prefix: path.Join("dists", state.record.Suite)}
	for _, component := range state.components {
		index, err := deb.SelectIndex(release, component, state.record.Architecture, state.byHash)
		if err != nil {
			return err
		}
		data, err := deb.AcquireIndex(ctx, fetcher, request.Cache, &index)
		if err != nil {
			return err
		}
		// Acquisition can succeed with a context that ended during it; the bytes
		// are verified but belong to a run that is over, so they are not parsed.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err := scanAcquiredIndex(ctx, data, &index, state, budget); err != nil {
			return err
		}
		state.record.Indexes = append(state.record.Indexes, lock.Index{
			Component: index.Component, Path: index.Path, SHA256: index.SHA256, Size: index.Size,
		})
	}
	return nil
}

// scanAcquiredIndex decodes one verified index into the repository state. Each
// stanza is charged and retained as it is decoded, and its relation fields are
// charged against the platform's shared relation budget before they are split, so
// a set of indexes is refused at the aggregate caps instead of after every index
// was retained. The visitor and the completion check cancellation, so a run that
// ends mid-index stops decoding instead of carrying on into the next stanza or
// into resolution.
func scanAcquiredIndex(ctx context.Context, data []byte, index *deb.Index, state *repository,
	budget *acquisitionBudget) error {
	platform := state.record.Platform
	err := deb.ScanPackagesBudgeted(data, index, state.record.Suite, budget.relationsFor(platform),
		func(pkg deb.Package) error {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if chargeErr := budget.charge(platform); chargeErr != nil {
				return chargeErr
			}
			state.packages = append(state.packages, pkg)
			return nil
		})
	if err != nil {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	return nil
}

type prefixFetcher struct {
	Fetcher
	prefix string
}

func (fetcher prefixFetcher) Fetch(ctx context.Context, name string) (io.ReadCloser, error) {
	return fetcher.Fetcher.Fetch(ctx, path.Join(fetcher.prefix, name))
}

func fetchBytes(ctx context.Context, fetcher Fetcher, name string, limit int64) ([]byte, error) {
	reader, err := fetcher.Fetch(ctx, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("repository metadata exceeds its bound")
	}
	return data, nil
}
