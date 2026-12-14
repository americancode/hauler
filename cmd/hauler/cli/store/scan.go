package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"text/tabwriter"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"hauler.dev/go/hauler/v2/pkg/content"
)

type ScanOptions struct {
	Output   string
	TempDir  string
	CacheDir string
	Offline  bool
}

type scanReport struct {
	StorePath string       `json:"store-path"`
	Artifacts []scanResult `json:"artifacts"`
}

type scanResult struct {
	Reference string          `json:"reference"`
	Type      string          `json:"type,omitempty"`
	Digest    string          `json:"digest"`
	Platform  string          `json:"platform,omitempty"`
	Status    string          `json:"status"`
	Detail    string          `json:"detail,omitempty"`
	Trivy     json.RawMessage `json:"trivy,omitempty"`
	findings  []scanFinding
}

type scanFinding struct {
	target   string
	id       string
	severity string
	title    string
}

func ScanCmd(ctx context.Context, path string, opts ScanOptions, out, diagnostics io.Writer) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("opening store: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("store path %q is not a directory", path)
	}

	oci, err := content.NewOCI(path)
	if err != nil {
		return err
	}
	var descriptors []ocispec.Descriptor
	if err := oci.Walk(func(_ string, desc ocispec.Descriptor) error {
		descriptors = append(descriptors, desc)
		return nil
	}); err != nil {
		return fmt.Errorf("reading store index: %w", err)
	}
	sort.Slice(descriptors, func(i, j int) bool {
		a, b := descriptors[i], descriptors[j]
		an, _ := content.ResolveName(a)
		bn, _ := content.ResolveName(b)
		if an != bn {
			return an < bn
		}
		if a.Digest != b.Digest {
			return a.Digest < b.Digest
		}
		return resolveCtype(a, "") < resolveCtype(b, "")
	})

	scanner := storeScanner{ctx: ctx, storePath: path, opts: opts, diagnostics: diagnostics}
	report := scanReport{StorePath: path, Artifacts: []scanResult{}}
	for _, desc := range descriptors {
		if err := ctx.Err(); err != nil {
			return err
		}
		ref, _ := content.ResolveName(desc)
		report.Artifacts = append(report.Artifacts, scanner.scanDescriptor(ref, desc, make(map[string]bool))...)
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if opts.Output == "json" {
		encoder := json.NewEncoder(out)
		encoder.SetIndent("", "  ")
		err = encoder.Encode(report)
	} else {
		err = report.writeTable(out)
	}
	if err != nil {
		return fmt.Errorf("writing scan report: %w", err)
	}

	var failed []scanResult
	skipped := 0
	targets := 0
	for _, artifact := range report.Artifacts {
		if artifact.Status == "skipped" {
			skipped++
			continue
		}
		targets++
		if artifact.Status == "error" {
			failed = append(failed, artifact)
		}
	}
	if len(failed) > 0 {
		var details []string
		for _, artifact := range failed {
			target := artifact.Reference
			if artifact.Platform != "" {
				target += " (" + artifact.Platform + ")"
			}
			if artifact.Detail != "" {
				target += ": " + artifact.Detail
			}
			details = append(details, target)
		}
		return fmt.Errorf("scan failed for %d of %d non-skipped store targets (%d skipped): %s", len(failed), targets, skipped, strings.Join(details, "; "))
	}
	return nil
}

func (r scanReport) writeTable(out io.Writer) error {
	var table bytes.Buffer
	fmt.Fprintf(&table, "Store: %s\n", r.StorePath)
	if len(r.Artifacts) == 0 {
		fmt.Fprintln(&table, "No artifacts in store.")
	}
	w := tabwriter.NewWriter(&table, 0, 4, 2, ' ', 0)
	if len(r.Artifacts) > 0 {
		fmt.Fprintln(w, "REFERENCE\tTYPE\tPLATFORM\tSTATUS\tFINDINGS")
	}
	for _, a := range r.Artifacts {
		findings := "-"
		if a.Status == "scanned" {
			findings = fmt.Sprint(len(a.findings))
		}
		if a.Detail != "" {
			findings = tableCell(a.Detail)
		}
		platform := a.Platform
		if platform == "" {
			platform = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", tableCell(a.Reference), a.Type, tableCell(platform), a.Status, findings)
	}
	w.Flush()
	for _, a := range r.Artifacts {
		if len(a.findings) == 0 {
			continue
		}
		fmt.Fprintf(&table, "\n%s (%s)\n", tableCell(a.Reference), a.Digest)
		fmt.Fprintln(w, "SEVERITY\tID\tTARGET\tDESCRIPTION")
		for _, f := range a.findings {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", tableCell(f.severity), tableCell(f.id), tableCell(f.target), tableCell(f.title))
		}
		w.Flush()
	}
	_, err := table.WriteTo(out)
	return err
}

func tableCell(value string) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return ' '
		}
		return r
	}, value)
}

type storeScanner struct {
	ctx         context.Context
	storePath   string
	opts        ScanOptions
	diagnostics io.Writer
	trivy       string
	trivyErr    error
}

func (s *storeScanner) runTrivy(target []string, result *scanResult) error {
	if s.trivy == "" && s.trivyErr == nil {
		s.trivy, s.trivyErr = exec.LookPath("trivy")
	}
	if s.trivyErr != nil {
		return fmt.Errorf("Trivy executable is required on PATH: %w", s.trivyErr)
	}
	// Hauler decides the output and exit status so a finding cannot interrupt the store scan.
	args := []string{target[0], "--quiet", "--skip-version-check", "--format", "json", "--output", "",
		"--scanners", "vuln,misconfig", "--exit-code", "0", "--list-all-pkgs=false"}
	if s.opts.Offline {
		args = append(args, "--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update", "--skip-vex-repo-update")
	}
	if s.opts.CacheDir != "" {
		args = append(args, "--cache-dir", s.opts.CacheDir)
	}
	args = append(args, target[1:]...)
	cmd := exec.CommandContext(s.ctx, s.trivy, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if result.Platform == "" {
		fmt.Fprintf(s.diagnostics, "Scanning %s\n", tableCell(result.Reference))
	} else {
		fmt.Fprintf(s.diagnostics, "Scanning %s (%s)\n", tableCell(result.Reference), tableCell(result.Platform))
	}
	data, err := cmd.Output()
	if err != nil {
		if detail := strings.TrimSpace(stderr.String()); detail != "" {
			return fmt.Errorf("Trivy: %w: %s", err, detail)
		}
		return fmt.Errorf("Trivy: %w", err)
	}
	var parsed struct {
		SchemaVersion int
		Results       []struct {
			Target          string
			Vulnerabilities []struct {
				VulnerabilityID  string
				Severity         string
				PkgName          string
				InstalledVersion string
				FixedVersion     string
			}
			Misconfigurations []struct {
				ID       string
				Severity string
				Title    string
				Status   string
			}
		}
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return fmt.Errorf("reading Trivy report: %w", err)
	}
	if parsed.SchemaVersion < 1 {
		return fmt.Errorf("Trivy report is missing its schema version")
	}
	for _, found := range parsed.Results {
		for _, v := range found.Vulnerabilities {
			title := v.PkgName + " " + v.InstalledVersion
			if v.FixedVersion != "" {
				title += " (fixed in " + v.FixedVersion + ")"
			}
			result.findings = append(result.findings, scanFinding{found.Target, v.VulnerabilityID, v.Severity, title})
		}
		for _, m := range found.Misconfigurations {
			if m.Status == "FAIL" {
				result.findings = append(result.findings, scanFinding{found.Target, m.ID, m.Severity, m.Title})
			}
		}
	}
	result.Trivy = data
	return nil
}
