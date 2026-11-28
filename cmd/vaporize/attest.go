package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"github.com/matt-mai/vapor/internal/attest"
	"github.com/matt-mai/vapor/internal/builder"
	"github.com/matt-mai/vapor/internal/oci"
	"github.com/matt-mai/vapor/internal/ui"
)

// attestationPhase renders the statements of every platform, after the images exist
// and before anything is exported.
const attestationPhase = 3

// The three formats a build can attach, as the short names a file and a report use.
const (
	kindSPDX       = "spdx"
	kindProvenance = "provenance"
	kindVEX        = "vex"
)

// statement is one rendered statement of one platform and the format it belongs to.
// document is the bare payload (SPDX, SLSA predicate, OpenVEX), which is what a scanner
// reads, and body is the in-toto statement that binds it to the image digest.
type statement struct {
	kind      string
	mediaType string
	document  []byte
	body      []byte
}

// buildAttestations renders one statement per platform and enabled format, writes them
// when a directory was asked for, and attaches them to the platform manifests. The
// payloads describe the image that was just built, so what a reader fetches and what
// it describes cannot disagree.
func (options *buildOptions) buildAttestations(reporter *ui.Reporter,
	built []builder.Image,
) ([]oci.Attached, error) {
	if err := options.reportPhase(reporter, attestationPhase, "render attestations", ""); err != nil {
		return nil, err
	}
	documents, err := attest.SBOMs(*options.spec.SBOM.Enabled, options.sbomInputs(built))
	if err != nil {
		return nil, err
	}
	attachments := make(map[oci.Platform][]oci.Attachment, len(built))
	rendered := make([]platformStatement, 0, len(built))
	for position := range built {
		if err := options.render(reporter, &built[position], documents, position,
			attachments, &rendered); err != nil {
			return nil, err
		}
	}
	if err := options.writeAttestations(rendered); err != nil {
		return nil, err
	}
	images := make([]oci.Image, 0, len(built))
	for position := range built {
		images = append(images, built[position].Image)
	}
	return oci.Attach(images, attachments)
}

// render produces one platform's statements and files them for attachment and for
// writing. documents holds one SPDX document per image, in build order, and nothing at
// all when the switch is off.
func (options *buildOptions) render(reporter *ui.Reporter, image *builder.Image,
	documents [][]byte, position int, attachments map[oci.Platform][]oci.Attachment,
	rendered *[]platformStatement,
) error {
	var spdx []byte
	if position < len(documents) {
		spdx = documents[position]
	}
	statements, err := options.platformStatements(image, spdx)
	if err != nil {
		return err
	}
	for _, entry := range statements {
		attachments[image.Platform] = append(attachments[image.Platform], oci.Attachment{
			Kind: entry.kind, MediaType: entry.mediaType, Payload: entry.body,
		})
		*rendered = append(*rendered, platformStatement{
			platform: image.Platform.String(), statement: entry,
		})
	}
	details := fmt.Sprintf("%d statements for %s", len(statements), image.Platform)
	return options.reportPhase(reporter, attestationPhase, "render attestations", details)
}

// platformStatement is one rendered statement with the platform it describes.
type platformStatement struct {
	platform  string
	statement statement
}

// sbomInputs describes every platform to the SPDX generator, in the order the images
// were built, so one call produces one document per platform.
func (options *buildOptions) sbomInputs(built []builder.Image) []attest.SBOMInput {
	inputs := make([]attest.SBOMInput, 0, len(built))
	for position := range built {
		image := &built[position]
		inputs = append(inputs, attest.SBOMInput{
			Name: options.spec.Image, Platform: image.Platform.String(),
			Subject: image.Image.ManifestDigest,
			Distro:  options.lock.Provider.Distro, Release: options.lock.Provider.Release,
			Repositories: options.lock.Repositories,
			Packages:     options.lock.Packages, Slices: options.lock.Slices,
			Artifacts: options.lock.Artifacts, Tree: image.Tree, Original: image.Original,
		})
	}
	return inputs
}

// platformStatements renders the statements one platform's spec enabled. SPDX follows
// sbom.enabled through the documents it was handed, provenance is always produced, and
// VEX is produced only when the spec makes a claim about this platform.
func (options *buildOptions) platformStatements(image *builder.Image,
	spdx []byte,
) ([]statement, error) {
	platform := image.Platform.String()
	subject := image.Image.ManifestDigest
	statements := make([]statement, 0, 3)
	if spdx != nil {
		entry, err := options.statement(kindSPDX, attest.PredicateTypeSPDX, subject, spdx)
		if err != nil {
			return nil, err
		}
		statements = append(statements, entry)
	}
	provenance, err := attest.Provenance(&attest.ProvenanceInput{
		Name: options.spec.Image, Platform: platform, Subject: subject, Lock: options.lock,
		Toolchain: attest.Toolchain{Name: "vaporize", Version: toolchainVersion()},
	})
	if err != nil {
		return nil, err
	}
	entry, err := options.statement(kindProvenance, attest.PredicateTypeSLSA, subject, provenance)
	if err != nil {
		return nil, err
	}
	statements = append(statements, entry)
	vex, err := options.vexStatement(image)
	if err != nil {
		return nil, err
	}
	statements = append(statements, vex...)
	return statements, nil
}

// vexStatement checks the spec's claims against one platform's finished tree and
// renders the document. A platform nobody claimed anything about produces nothing,
// because an OpenVEX document has to state something.
func (options *buildOptions) vexStatement(image *builder.Image) ([]statement, error) {
	vexInput := &attest.VEXInput{
		Name: options.spec.Image, Subject: image.Image.ManifestDigest, Tree: image.Tree,
		AbsentChecks: *options.spec.VEX.CheckAbsentPaths,
		Platform:     image.Platform.String(),
		Distro:       options.lock.Provider.Distro, Release: options.lock.Provider.Release,
		Repositories: options.lock.Repositories,
		Claims:       options.spec.VEX.Assertions, Packages: options.lock.Packages,
		Slices: options.lock.Slices, Artifacts: options.lock.Artifacts,
	}
	for _, document := range options.documents {
		imported, err := attest.ImportClaims(vexInput, document)
		if err != nil {
			return nil, fmt.Errorf("import VEX input: %w", err)
		}
		vexInput.Imported = append(vexInput.Imported, imported...)
	}
	payload, err := attest.VEX(vexInput)
	if errors.Is(err, attest.ErrNoClaims) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	entry, err := options.statement(kindVEX, attest.PredicateTypeOpenVEX,
		image.Image.ManifestDigest, payload)
	if err != nil {
		return nil, err
	}
	return []statement{entry}, nil
}

// statement binds a bare document to the image digest with an in-toto statement, which
// is the layer format, and keeps the document beside it for the directory output. A
// key wraps the statement in a DSSE envelope; the document is signed by nothing,
// because a signature covers the statement that carries it.
func (options *buildOptions) statement(kind, predicateType, subject string,
	document []byte,
) (statement, error) {
	wrapped, err := attest.DocumentStatement(predicateType, subject, options.spec.Image, document)
	if err != nil {
		return statement{}, err
	}
	signed, isSigned, err := attest.MaybeSigned(options.key, attest.PayloadTypeInToto, wrapped)
	if err != nil {
		return statement{}, err
	}
	return statement{
		kind: kind, mediaType: mediaTypeOf(isSigned), document: document, body: signed,
	}, nil
}

// attestationKinds are the statement formats a build can write, so a file naming one
// of them is a file a build wrote.
var attestationKinds = []string{kindSPDX, kindProvenance, kindVEX}

// writeAttestations writes the bare document of every statement when a directory was
// asked for. A bare document is what a scanner reads, so the files can be consumed
// without unwrapping anything; the signature lives on the attached statement alone.
// Each file is replaced by a rename, so a reader sees the previous document or the
// complete new one.
//
// Every image writes into its own directory, and one the build reused is cleaned of the
// statements this build did not write: a claim this build withdrew would otherwise stay
// behind and be read beside the new statements as if it still held. The image's directory
// is validated and then opened once, and every write and removal goes through that open
// handle, so a symlink at the image's own directory is refused and a name replaced after
// the open cannot redirect a later operation into a directory the build does not own.
func (options *buildOptions) writeAttestations(rendered []platformStatement) error {
	if options.attestationsDir == "" {
		return nil
	}
	if err := os.MkdirAll(options.attestationsDir, 0o750); err != nil {
		return fmt.Errorf("create attestations directory: %w", err)
	}
	root, err := os.OpenRoot(options.attestationsDir)
	if err != nil {
		return fmt.Errorf("open attestations directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	dir := attestationImageDir(options.spec.Image)
	imageDir, err := openImageDir(root, options.attestationsDir, dir)
	if err != nil {
		return err
	}
	defer func() { _ = imageDir.Close() }()
	written := make(map[string]bool, len(rendered))
	for position := range rendered {
		entry := &rendered[position]
		name := attestationFileName(entry.platform, entry.statement.kind)
		written[name] = true
		if err := writeAtomic(imageDir, ".", name, entry.statement.document); err != nil {
			return fmt.Errorf("write attestation %s: %w", name, err)
		}
	}
	return retireAttestations(imageDir, written)
}

// openImageDir creates the image's own directory inside root, or accepts the plain
// directory already there, and opens it once. A symlink at that name is refused:
// following it would redirect the build's writes and retirement into a directory it
// does not own. The returned root is the validated directory itself, so every later
// write and removal reaches that directory even if the name is replaced after the
// open; the identity check refuses a name that changed between validation and open.
func openImageDir(root *os.Root, rootPath, name string) (*os.Root, error) {
	err := root.Mkdir(name, 0o750)
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("create attestations directory: %w", err)
	}
	info, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("inspect attestations directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("attestations directory %s is not a plain directory", name)
	}
	opened, err := os.OpenRoot(filepath.Join(rootPath, name))
	if err != nil {
		return nil, fmt.Errorf("open attestations directory: %w", err)
	}
	openedInfo, err := opened.Stat(".")
	if err != nil {
		_ = opened.Close()
		return nil, fmt.Errorf("inspect attestations directory: %w", err)
	}
	if !os.SameFile(info, openedInfo) {
		_ = opened.Close()
		return nil, fmt.Errorf("attestations directory %s changed before it was opened", name)
	}
	return opened, nil
}

// retireAttestations removes the statements of one image that this build did not write.
// The root is the image's own directory, opened once, so a name replaced after the open
// cannot redirect a removal. The directory holds that image's files alone, and only a
// name its build could have produced is removed, so a file a scan or a person left there
// keeps its own name.
func retireAttestations(root *os.Root, written map[string]bool) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return fmt.Errorf("read attestations directory: %w", err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if written[name] || entry.IsDir() || !couldHaveWritten(name) {
			continue
		}
		if err := root.Remove(name); err != nil {
			return fmt.Errorf("remove retired attestation %s: %w", name, err)
		}
	}
	return nil
}

// maxImageDirName is the longest name a file system accepts for one directory cell
// (NAME_MAX), so an image's directory is never rejected as too long.
const maxImageDirName = 255

// attestationImageDir is the directory one image's statements are written to. The
// separators of an image name, and the escape character itself, are percent-encoded,
// so two images that differ never share a directory: without the escape, 'reg/a-b' and
// 'reg/a/b' would both become 'reg-a-b'. A name whose encoding exceeds the file
// system's name limit keeps a readable prefix and the digest of the full name; '='
// cannot occur in an encoded name, so a long name never shares a directory with a
// short one.
func attestationImageDir(name string) string {
	encoded := strings.NewReplacer("%", "%25", "/", "%2F", ":", "%3A").Replace(name)
	if len(encoded) <= maxImageDirName {
		return encoded
	}
	digest := sha256.Sum256([]byte(name))
	encodedDigest := hex.EncodeToString(digest[:])
	return encoded[:maxImageDirName-len(encodedDigest)-1] + "=" + encodedDigest
}

// couldHaveWritten reports whether a name is one this image's build produces. The set is
// fixed, so recognizing one needs no parsing of another image's name.
func couldHaveWritten(name string) bool {
	for _, platform := range oci.SupportedPlatforms {
		for _, kind := range attestationKinds {
			if name == attestationFileName(platform.String(), kind) {
				return true
			}
		}
	}
	return false
}

// mediaTypeOf names the encoded bytes, so a consumer reads a signed envelope as a DSSE
// envelope and an unsigned statement as a statement instead of trusting the file name.
func mediaTypeOf(signed bool) string {
	if signed {
		return oci.MediaTypeDSSE
	}
	return oci.MediaTypeInToto
}

// attestationFileName names one statement inside its image's directory. The directory
// already names the image, so the platform and the format identify the file.
func attestationFileName(platform, kind string) string {
	return strings.ReplaceAll(platform, "/", "-") + "-" + kind + ".json"
}

// toolchainVersion names the build that produced a statement. It is the module version
// the tool was built from, so two builds by the same release carry the same value. A
// binary built by a release pipeline carries no module version, so it reports the
// version stamped into it instead, which is the same value for the same release.
func toolchainVersion() string {
	if version != "" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "development"
}
