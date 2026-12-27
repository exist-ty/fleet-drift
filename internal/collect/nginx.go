package collect

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

var nginxCollectSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func defaultConfigFileHasher(path string) (string, error) {
	return hashRegularFileNoFollow(path, maxAuditedConfigBytes)
}

func collectNginx(ctx context.Context, exec CommandExecutor, prof *Profile) (*domain.NginxSnapshot, error) {
	return collectNginxWithHasher(ctx, exec, prof, defaultConfigFileHasher)
}

func collectNginxWithHasher(ctx context.Context, exec CommandExecutor, prof *Profile, hashFile func(string) (string, error)) (*domain.NginxSnapshot, error) {
	if hashFile == nil {
		hashFile = defaultConfigFileHasher
	}
	snap := &domain.NginxSnapshot{
		Files: make(map[string]domain.NginxFileActual),
	}
	if prof == nil || prof.Nginx == nil {
		return snap, nil
	}
	cfg := prof.Nginx
	confDir := strings.TrimRight(cfg.ConfDir, "/")
	if confDir == "" {
		confDir = "/etc/nginx/conf.d"
	}
	if !isCanonicalAbs(confDir) {
		return nil, fmt.Errorf("invalid nginx conf_dir %q", confDir)
	}

	managedSet := make(map[string]bool, len(cfg.ManagedFiles))
	var managedPaths []string
	for _, p := range cfg.ManagedFiles {
		if !isCanonicalAbs(p) {
			return nil, fmt.Errorf("invalid nginx managed file path %q", p)
		}
		if reason := domain.NginxForbiddenArtifactReason(p); reason != "" {
			return nil, fmt.Errorf("forbidden nginx managed file path %q (%s)", p, reason)
		}
		managedSet[p] = true
		managedPaths = append(managedPaths, p)
	}
	var secretPaths []string
	for _, p := range cfg.ExternalSecretFiles {
		if !isCanonicalAbs(p) {
			return nil, fmt.Errorf("invalid nginx external_secret_files path %q", p)
		}
		if managedSet[p] {
			return nil, fmt.Errorf("nginx path %q cannot be both managed and external secret", p)
		}
		secretPaths = append(secretPaths, p)
	}

	// 1. conf.d directory entry names only.
	lsOut, err := exec.Run(ctx, "/usr/bin/ls", "-1", "--", confDir)
	if err != nil {
		return nil, fmt.Errorf("list nginx conf_dir %q: %w", confDir, err)
	}
	for _, ln := range strings.Split(string(lsOut), "\n") {
		name := strings.TrimSpace(ln)
		if name != "" {
			snap.ConfDirEntries = append(snap.ConfDirEntries, name)
		}
	}
	slices.Sort(snap.ConfDirEntries)

	// 2. stat metadata for BOTH managed files and external secret files.
	allStatPaths := make([]string, 0, len(managedPaths)+len(secretPaths))
	allStatPaths = append(allStatPaths, managedPaths...)
	allStatPaths = append(allStatPaths, secretPaths...)
	fileTypes := make(map[string]string, len(allStatPaths))
	for _, p := range allStatPaths {
		out, err := exec.Run(ctx, "/usr/bin/stat", "-c", "%F|%a|%U|%G|%n", "--", p)
		if err != nil {
			if isStatNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("stat %q: %w", p, err)
		}
		line := strings.TrimSpace(string(out))
		parts := strings.SplitN(line, "|", 5)
		if len(parts) != 5 {
			return nil, fmt.Errorf("malformed stat output for %q", p)
		}
		fileTypes[parts[4]] = parts[0]
		snap.Files[parts[4]] = domain.NginxFileActual{
			Path:  parts[4],
			Mode:  domain.NormalizeFileMode(parts[1]),
			Owner: parts[2],
			Group: parts[3],
		}
	}

	// 3. In-process streaming SHA-256 (O_NOFOLLOW|O_NONBLOCK) for regular managed non-secret files ONLY
	// (NEVER external_secret_files or non-regular files; closes the stat -> sha256sum TOCTOU window).
	for _, p := range managedPaths {
		entry, exists := snap.Files[p]
		if !exists {
			continue
		}
		if fileTypes[p] != "regular file" {
			return nil, fmt.Errorf("refusing sha256 on non-regular nginx managed path %q (type=%q)", p, fileTypes[p])
		}
		digest, err := hashFile(p)
		if err != nil {
			return nil, fmt.Errorf("hash nginx managed file %q: %w", p, err)
		}
		norm := strings.ToLower(strings.TrimSpace(digest))
		if !nginxCollectSHA256Re.MatchString(norm) {
			return nil, fmt.Errorf("invalid sha256 digest for nginx managed file %q", p)
		}
		entry.SHA256 = norm
		snap.Files[p] = entry
	}

	// 4. nginx -t syntax check (records non-zero rc without failing the entire snapshot).
	if se, ok := exec.(StatusExecutor); ok {
		stdout, stderr, rc, err := se.RunWithStatus(ctx, "/usr/sbin/nginx", "-t")
		if err != nil {
			return nil, fmt.Errorf("nginx -t: %w", err)
		}
		combined := strings.TrimSpace(string(stdout) + "\n" + string(stderr))
		snap.NginxTRC = &rc
		snap.NginxTOutput = domain.Redact(combined)
	} else {
		out, err := exec.Run(ctx, "/usr/sbin/nginx", "-t")
		rc := 0
		msg := strings.TrimSpace(string(out))
		if err != nil {
			rc = 1
			msg = err.Error()
		}
		snap.NginxTRC = &rc
		snap.NginxTOutput = domain.Redact(msg)
	}

	return snap, nil
}
