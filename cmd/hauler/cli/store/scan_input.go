package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	digest "github.com/opencontainers/go-digest"
	"github.com/opencontainers/image-spec/specs-go"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"hauler.dev/go/hauler/v2/internal/mapper"
	"hauler.dev/go/hauler/v2/pkg/consts"
	"hauler.dev/go/hauler/v2/pkg/content"
)

func (s *storeScanner) scanDescriptor(ref string, desc ocispec.Descriptor, parents map[string]bool) []scanResult {
	result := scanResult{Reference: ref, Digest: desc.Digest.String(), Type: resolveCtype(desc, "")}
	if desc.Platform != nil {
		result.Platform = scanPlatform(*desc.Platform)
	}
	failed := func(err error) []scanResult {
		result.Status, result.Detail = "error", err.Error()
		return []scanResult{result}
	}
	skipped := func(reason string) []scanResult {
		result.Status, result.Detail = "skipped", reason
		return []scanResult{result}
	}
	if err := s.ctx.Err(); err != nil {
		return failed(err)
	}
	switch result.Type {
	case "sigs", "atts", "sbom", "referrer":
		return skipped("image metadata")
	}
	if desc.Annotations["vnd.docker.reference.type"] == "attestation-manifest" {
		result.Type = "attestation"
		return skipped("image metadata")
	}
	if isIndexMediaType(desc.MediaType) {
		if parents[result.Digest] {
			return failed(fmt.Errorf("cycle in image index"))
		}
		var index ocispec.Index
		if err := s.readBlobJSON(desc, &index); err != nil {
			return failed(err)
		}
		if len(index.Manifests) == 0 {
			return failed(fmt.Errorf("image index has no manifests"))
		}
		parents[result.Digest] = true
		defer delete(parents, result.Digest)
		var results []scanResult
		for _, child := range index.Manifests {
			results = append(results, s.scanDescriptor(ref, child, parents)...)
		}
		return results
	}
	switch desc.MediaType {
	case ocispec.MediaTypeImageManifest, consts.DockerManifestSchema2:
	default:
		result.Type = "artifact"
		return skipped("unsupported manifest type " + desc.MediaType)
	}

	var manifest ocispec.Manifest
	if err := s.readBlobJSON(desc, &manifest); err != nil {
		return failed(err)
	}
	result.Type = resolveCtype(desc, manifest.Config.MediaType)
	if manifest.Config.MediaType == consts.ChartLayerMediaType {
		result.Type = "chart"
	}
	if manifest.Subject != nil {
		result.Type = "referrer"
		return skipped("image metadata")
	}
	image := manifest.ArtifactType == "" && isContainerImageManifest(manifest)
	if image && result.Platform == "" {
		var platform ocispec.Platform
		if err := s.readBlobJSON(manifest.Config, &platform); err != nil {
			return failed(err)
		}
		result.Platform = scanPlatform(platform)
	}
	if !image && result.Type == "image" {
		result.Type = "artifact"
		for _, layer := range manifest.Layers {
			if layer.Annotations[ocispec.AnnotationTitle] != "" {
				result.Type = "file"
				break
			}
		}
		if result.Type == "artifact" {
			return skipped("unsupported artifact config " + manifest.Config.MediaType)
		}
	}

	workDir, err := os.MkdirTemp(s.opts.TempDir, "hauler-scan-")
	if err != nil {
		return failed(err)
	}
	defer os.RemoveAll(workDir)
	workDir, err = filepath.Abs(workDir)
	if err != nil {
		return failed(err)
	}
	var target []string
	if image {
		err = s.stageImage(workDir, desc, manifest)
		// The digest selector also prevents Trivy from parsing a Windows drive colon as a tag separator.
		target = []string{"image", "--input", workDir + "@" + result.Digest}
	} else {
		var path string
		path, err = s.stageFilesystem(workDir, result.Type, manifest)
		target = []string{"filesystem", path}
	}
	if err != nil {
		return failed(err)
	}
	if err := s.runTrivy(target, &result); err != nil {
		return failed(err)
	}
	result.Status = "scanned"
	return []scanResult{result}
}

func scanPlatform(platform ocispec.Platform) string {
	if platform.OS == "" || platform.Architecture == "" {
		return ""
	}
	value := platform.OS + "/" + platform.Architecture
	if platform.Variant != "" {
		value += "/" + platform.Variant
	}
	return value
}

func scanBlobPath(desc ocispec.Descriptor) (string, error) {
	if err := desc.Digest.Validate(); err != nil {
		return "", fmt.Errorf("invalid blob digest %q: %w", desc.Digest, err)
	}
	return filepath.Join(ocispec.ImageBlobsDir, desc.Digest.Algorithm().String(), desc.Digest.Encoded()), nil
}

func (s *storeScanner) openBlob(desc ocispec.Descriptor) (*os.File, error) {
	path, err := scanBlobPath(desc)
	if err != nil {
		return nil, err
	}
	return os.Open(filepath.Join(s.storePath, path))
}

func (s *storeScanner) readBlobJSON(desc ocispec.Descriptor, dest any) error {
	reader, err := s.openBlob(desc)
	if err != nil {
		return err
	}
	defer reader.Close()
	if err := json.NewDecoder(reader).Decode(dest); err != nil {
		return fmt.Errorf("decoding blob %s: %w", desc.Digest, err)
	}
	return nil
}

func (s *storeScanner) stageImage(dir string, desc ocispec.Descriptor, manifest ocispec.Manifest) error {
	// A single-manifest layout selects exactly one platform, including children
	// of nested indexes and images for a different architecture than the host.
	index := ocispec.Index{
		Versioned: specs.Versioned{SchemaVersion: 2},
		Manifests: []ocispec.Descriptor{{MediaType: desc.MediaType, Digest: desc.Digest, Size: desc.Size}},
	}
	data, err := json.Marshal(index)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ocispec.ImageIndexFile), data, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ocispec.ImageLayoutFile), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o600); err != nil {
		return err
	}
	staged := make(map[digest.Digest]bool)
	for _, blob := range append([]ocispec.Descriptor{desc, manifest.Config}, manifest.Layers...) {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		if staged[blob.Digest] {
			continue
		}
		path, err := scanBlobPath(blob)
		if err != nil {
			return err
		}
		src, dst := filepath.Join(s.storePath, path), filepath.Join(dir, path)
		info, err := os.Stat(src)
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Size() != blob.Size {
			return fmt.Errorf("blob %s is not a regular file of the expected size (%d bytes)", blob.Digest, blob.Size)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.Link(src, dst); err != nil {
			// Trivy requires regular files in an OCI layout and rejects symlinks.
			// Copy when the store and temp directory are on different filesystems.
			if err := copyScanBlob(src, dst); err != nil {
				return fmt.Errorf("staging blob %s: %w", blob.Digest, err)
			}
		}
		staged[blob.Digest] = true
	}
	return nil
}

func copyScanBlob(src, dst string) error {
	r, err := os.Open(src)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	return errors.Join(err, w.Close())
}

func (s *storeScanner) stageFilesystem(dir, kind string, manifest ocispec.Manifest) (string, error) {
	target, err := mapper.FromManifest(manifest, dir)
	if err != nil {
		return "", err
	}
	pusher, err := target.Pusher(s.ctx, "")
	if err != nil {
		return "", err
	}
	if len(manifest.Layers) == 0 {
		return "", fmt.Errorf("artifact has no payload layers")
	}
	for _, layer := range manifest.Layers {
		if err := s.ctx.Err(); err != nil {
			return "", err
		}
		r, err := s.openBlob(layer)
		if err != nil {
			return "", err
		}
		w, err := pusher.Push(s.ctx, layer)
		if err != nil {
			r.Close()
			return "", err
		}
		_, copyErr := io.Copy(w, r)
		if err := errors.Join(copyErr, r.Close(), w.Close()); err != nil {
			return "", err
		}
	}
	if kind != "git" {
		return dir, nil
	}
	layer := manifest.Layers[0]
	title := layer.Annotations[ocispec.AnnotationTitle]
	if len(manifest.Layers) != 1 || !filepath.IsLocal(title) || filepath.Clean(title) == "." || layer.Annotations[content.AnnotationUnpack] != "true" {
		return "", fmt.Errorf("invalid Git repository payload")
	}
	checkout := filepath.Join(dir, "checkout")
	if err := os.Mkdir(checkout, 0o700); err != nil {
		return "", err
	}
	return checkout, s.stageGitHead(filepath.Join(dir, title), checkout)
}

func (s *storeScanner) stageGitHead(repoPath, checkout string) error {
	repo, err := git.PlainOpen(repoPath)
	if err != nil {
		return err
	}
	head, err := repo.Head()
	if err != nil {
		return err
	}
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return err
	}
	files, err := commit.Files()
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(checkout)
	if err != nil {
		files.Close()
		return err
	}
	defer root.Close()
	return files.ForEach(func(file *object.File) error {
		if err := s.ctx.Err(); err != nil {
			return err
		}
		switch file.Mode {
		case filemode.Regular, filemode.Deprecated, filemode.Executable:
		default:
			return nil
		}
		name := filepath.FromSlash(file.Name)
		if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		reader, err := file.Reader()
		if err != nil {
			return err
		}
		defer reader.Close()
		out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, reader)
		return errors.Join(err, out.Close())
	})
}
