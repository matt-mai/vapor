package builder_test

import (
	"strings"
	"testing"

	"github.com/matt-mai/vapor/internal/builder"
	schemacontents "github.com/matt-mai/vapor/internal/schema/contents"
	"github.com/matt-mai/vapor/internal/schema/filesystem"
	"github.com/matt-mai/vapor/internal/schema/lock"
)

// The artifact link fixture roots one unpacked artifact at artifactDest and ships
// the link artifactLink inside it. The link's target names a component,
// artifactLinkComponent, the artifact itself does not supply.
const (
	artifactDest          = "/opt/app"
	artifactLink          = artifactDest + "/log"
	artifactLinkComponent = artifactDest + "/logs"
)

// An artifact link is confined to its destination when the artifact is placed,
// but another input can supply a component of the link's path and change where
// the same link resolves. The artifact ships /opt/app/log -> logs/current, which
// resolves to /opt/app/logs/current inside its own destination, so placement
// accepts it. A declared /opt/app/logs -> /var/log from another input turns the
// same link into /var/log/current in the assembled tree, and only the final-tree
// check refuses the build: the image-wide link check still passes, because
// /var/log/current is inside the image root.
func TestBuild_RejectsAnArtifactLinkThatLeavesItsDestinationAfterMerge(t *testing.T) {
	inputs, store := contentFixture(t)
	payload := gzipBytes(t, tarBytes(t, tarMember{
		name: "./log", link: "logs/current", mode: 0o777,
	}))
	digest, size := storeFile(t, store, payload)
	unpack := schemacontents.ArtifactUnpackArchive
	inputs.Lockfile.Artifacts = []lock.Artifact{{
		Name: "app", Platform: "linux/amd64", Path: "files/app.tar.gz",
		SHA256: digest, Size: size, Dest: artifactDest, Unpack: &unpack,
		SBOM: schemacontents.ArtifactIdentity{Name: "app", Version: "1.0"},
	}}
	declared := strings.Replace(contentSpec, "\nfilesystem:", `
  artifacts:
    - name: app
      platforms: [linux/amd64]
      dest: `+artifactDest+`
      unpack: true
      sbom: {name: app, version: "1.0"}
      sources:
        - platforms: [linux/amd64]
          path: files/app.tar.gz
          sha256: `+digest+`

filesystem:`, 1)
	inputs.Spec = loadSpec(t, declared)
	reseal(t, inputs)
	// The other input: a declared symlink supplying the path component the
	// artifact's link resolves through.
	inputs.Spec.Filesystem.Paths = append(inputs.Spec.Filesystem.Paths, filesystem.Path{
		Path: artifactLinkComponent, Type: "symlink", Mode: new("0777"), Target: new("/var/log"),
	})
	reseal(t, inputs)

	input, err := builder.Open(t.Context(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	content, err := input.Content(t.Context(), "linux/amd64")
	if err != nil {
		t.Fatalf("Content: %v", err)
	}
	// Before the declared link merges, the artifact's link resolves inside its
	// own destination, so placement and merge both accept it.
	resolved, err := content.Tree.Resolve(artifactLink)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if resolved != artifactLinkComponent+"/current" {
		t.Fatalf("merged link resolves to %q, want %q", resolved, artifactLinkComponent+"/current")
	}
	_, err = input.Assemble(t.Context(), content, "linux/amd64")
	if err == nil {
		t.Fatal("Assemble accepted an artifact link another input redirected outside its destination")
	}
	if !strings.Contains(err.Error(), "outside") {
		t.Fatalf("Assemble error = %v, want a destination confinement error", err)
	}
}
