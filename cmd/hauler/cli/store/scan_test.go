package store

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"hauler.dev/go/hauler/v2/pkg/consts"
)

func TestScanStoreReportsLocalPlatformsAndContinuesAfterErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake Trivy uses a POSIX shell")
	}
	storePath, bin, work := t.TempDir(), t.TempDir(), t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	trivy := `#!/bin/sh
mode=$1
for arg do
  target=$arg
  [ "$arg" != "--offline-scan" ] || offline=yes
done
[ "$offline" = yes ] || exit 20
case "$mode" in
  image) layout=${target%@*}; [ -f "$layout/oci-layout" ] && [ -f "$layout/index.json" ] || exit 21 ;;
  filesystem) [ -f "$target/Dockerfile" ] || exit 22 ;;
  *) exit 23 ;;
esac
printf '%s\n' '{"SchemaVersion":2,"Results":[{"Target":"test","Vulnerabilities":[{"VulnerabilityID":"CVE-test","Severity":"HIGH","PkgName":"pkg"}]}]}'
`
	if err := os.WriteFile(filepath.Join(bin, "trivy"), []byte(trivy), 0o700); err != nil {
		t.Fatal(err)
	}

	writeBlob := func(media string, data []byte) ocispec.Descriptor {
		t.Helper()
		desc := ocispec.Descriptor{MediaType: media, Size: int64(len(data)), Digest: digest.FromBytes(data)}
		rel, err := scanBlobPath(desc)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(storePath, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return desc
	}
	toJSON := func(value any) []byte {
		t.Helper()
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	version := specs.Versioned{SchemaVersion: 2}
	makeImage := func(arch string) ocispec.Descriptor {
		platform := ocispec.Platform{OS: "linux", Architecture: arch}
		config := writeBlob(ocispec.MediaTypeImageConfig, toJSON(platform))
		desc := writeBlob(ocispec.MediaTypeImageManifest, toJSON(ocispec.Manifest{Versioned: version, Config: config}))
		desc.Platform = &platform
		return desc
	}
	named := func(desc ocispec.Descriptor, name, kind string) ocispec.Descriptor {
		desc.Annotations = map[string]string{ocispec.AnnotationRefName: name, consts.KindAnnotationName: kind}
		return desc
	}
	amd64, arm64 := makeImage("amd64"), makeImage("arm64")
	nested := writeBlob(consts.DockerManifestListSchema2, toJSON(ocispec.Index{Versioned: version, Manifests: []ocispec.Descriptor{arm64}}))
	index := writeBlob(ocispec.MediaTypeImageIndex, toJSON(ocispec.Index{Versioned: version, Manifests: []ocispec.Descriptor{amd64, nested}}))

	payload := writeBlob(consts.FileLayerMediaType, []byte("FROM scratch\n"))
	payload.Annotations = map[string]string{ocispec.AnnotationTitle: "Dockerfile"}
	file := writeBlob(ocispec.MediaTypeImageManifest, toJSON(ocispec.Manifest{
		Versioned: version,
		Config:    ocispec.Descriptor{MediaType: consts.FileLocalConfigMediaType},
		Layers:    []ocispec.Descriptor{payload},
	}))
	missing := ocispec.Descriptor{MediaType: ocispec.MediaTypeImageManifest, Digest: digest.FromString("missing blob")}
	root := ocispec.Index{Versioned: version, Manifests: []ocispec.Descriptor{
		named(file, "example.test/file:tag", consts.KindAnnotationImage),
		named(index, "example.test/multi:tag", consts.KindAnnotationIndex),
		named(missing, "example.test/broken:tag", consts.KindAnnotationImage),
		named(missing, "example.test/multi:tag", consts.KindAnnotationSboms),
	}}
	if err := os.WriteFile(filepath.Join(storePath, ocispec.ImageIndexFile), toJSON(root), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, diagnostics bytes.Buffer
	err := ScanCmd(context.Background(), storePath, ScanOptions{Output: "json", Offline: true, TempDir: work}, &out, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "1 of 5 store targets") {
		t.Fatalf("expected one target error, got %v\n%s", err, out.String())
	}
	var report scanReport
	if err := json.Unmarshal(out.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	var scanned, skipped, failed int
	var platforms []string
	for _, result := range report.Artifacts {
		switch result.Status {
		case "scanned":
			scanned++
			if !bytes.Contains(result.Trivy, []byte("CVE-test")) {
				t.Errorf("missing Trivy output for %s", result.Reference)
			}
			if result.Type == "image" {
				platforms = append(platforms, result.Platform)
			}
		case "skipped":
			skipped++
		case "error":
			failed++
		}
	}
	if scanned != 3 || skipped != 1 || failed != 1 || strings.Join(platforms, ",") != "linux/amd64,linux/arm64" {
		t.Fatalf("unexpected report: %s", out.String())
	}
	entries, err := os.ReadDir(work)
	if err != nil || len(entries) != 0 {
		t.Fatalf("scan left temporary files: %v, %v", entries, err)
	}
}
