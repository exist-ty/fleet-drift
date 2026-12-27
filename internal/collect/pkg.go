package collect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

const (
	aptSourcesDir = "/etc/apt/sources.list.d"
	aptPrefsDir   = "/etc/apt/preferences.d"
)

var nonAptSuffixes = []string{
	".bak",
	".dpkg-old",
	".dpkg-new",
	".dpkg-dist",
	".disabled",
	".ucf-old",
	".ucf-new",
	".ucf-dist",
	".tmp",
	"~",
}

func collectPkg(ctx context.Context, exec CommandExecutor) (*domain.PkgSnapshot, error) {
	dpkgOut, err := exec.Run(ctx, "/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n")
	if err != nil {
		return nil, fmt.Errorf("dpkg-query: %w", err)
	}
	sources, err := readAptDir(aptSourcesDir, ".sources", false)
	if err != nil {
		return nil, err
	}
	pins, err := readAptDir(aptPrefsDir, "", true)
	if err != nil {
		return nil, err
	}

	// Strictly read-only simulation (`-s`, `Debug::NoLocking=1`); fail-closed on errors.
	simOut, simErr := exec.Run(ctx, "/usr/bin/apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade")
	if simErr != nil {
		return nil, fmt.Errorf("apt-get -s upgrade: %w", simErr)
	}
	secUpgradable := parseAptSecurityUpgradables(string(simOut))

	var manualPkgs []string
	manualOut, manualErr := exec.Run(ctx, "/usr/bin/apt-mark", "showmanual")
	if manualErr != nil {
		if !isBinaryNotFound(manualErr) {
			return nil, fmt.Errorf("apt-mark showmanual: %w", manualErr)
		}
	} else {
		manualPkgs = parseManualPackages(string(manualOut))
	}

	var runningKernel string
	unameOut, unameErr := exec.Run(ctx, "/usr/bin/uname", "-r")
	if unameErr != nil {
		if !isBinaryNotFound(unameErr) {
			return nil, fmt.Errorf("uname -r: %w", unameErr)
		}
	} else {
		runningKernel = strings.TrimSpace(string(unameOut))
	}

	return &domain.PkgSnapshot{
		Packages:           domain.ParseDpkgQuery(string(dpkgOut)),
		Sources:            sources,
		Pins:               pins,
		SecurityUpgradable: secUpgradable,
		ManualPackages:     manualPkgs,
		RunningKernel:      runningKernel,
	}, nil
}

func parseManualPackages(raw string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rawLine := range strings.Split(raw, "\n") {
		pkg := strings.TrimSpace(rawLine)
		if pkg == "" || seen[pkg] {
			continue
		}
		seen[pkg] = true
		out = append(out, pkg)
	}
	slices.Sort(out)
	return out
}

func isIgnoredAptFilename(name string) bool {
	if strings.HasPrefix(name, ".") || strings.EqualFold(name, "README") || strings.EqualFold(name, "README.md") {
		return true
	}
	lower := strings.ToLower(name)
	for _, sfx := range nonAptSuffixes {
		if strings.HasSuffix(lower, sfx) {
			return true
		}
	}
	return false
}

func readAptDir(dir, requiredSuffix string, isPrefs bool) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("read dir %q: %w", dir, err)
	}
	out := make(map[string]string)
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || isIgnoredAptFilename(name) {
			continue
		}
		if requiredSuffix != "" && !strings.HasSuffix(name, requiredSuffix) {
			continue
		}
		if isPrefs {
			// APT preferences(5) reads files with no extension or .pref (plus valid [A-Za-z0-9._-]+ names).
			if ext := filepath.Ext(name); ext != "" && ext != ".pref" {
				continue
			}
		}
		full := filepath.Join(dir, name)
		info, err := os.Lstat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("lstat %q: %w", full, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		data, err := readRegularNoFollowBounded(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read %q: %w", full, err)
		}
		out[name] = domain.Redact(string(data))
	}
	return out, nil
}

func parseAptSecurityUpgradables(simOutput string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, rawLine := range strings.Split(simOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		openIdx := strings.IndexByte(line, '(')
		closeIdx := strings.LastIndexByte(line, ')')
		if openIdx < 0 || closeIdx <= openIdx {
			continue
		}
		meta := strings.ToLower(line[openIdx+1 : closeIdx])
		if !strings.Contains(meta, "security") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && !seen[fields[1]] {
			seen[fields[1]] = true
			out = append(out, fields[1])
		}
	}
	slices.Sort(out)
	return out
}
