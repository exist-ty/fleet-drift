package collect

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

var caddyCollectSHA256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func collectCaddy(ctx context.Context, exec CommandExecutor, prof *Profile, now func() time.Time) (*domain.CaddySnapshot, error) {
	return collectCaddyWithHasher(ctx, exec, prof, now, defaultConfigFileHasher)
}

func collectCaddyWithHasher(ctx context.Context, exec CommandExecutor, prof *Profile, now func() time.Time, hashFile func(string) (string, error)) (*domain.CaddySnapshot, error) {
	if hashFile == nil {
		hashFile = defaultConfigFileHasher
	}
	snap := &domain.CaddySnapshot{
		Files:    make(map[string]domain.CaddyFileActual),
		TLSCerts: make(map[string]domain.TLSCertActual),
	}
	if prof == nil || prof.Caddy == nil {
		return snap, nil
	}
	cfg := prof.Caddy

	mainCfg := cfg.MainConfig
	if mainCfg != "" {
		if !isCanonicalAbs(mainCfg) {
			return nil, fmt.Errorf("invalid caddy main_config %q", mainCfg)
		}
		if reason := domain.CaddyForbiddenArtifactReason(mainCfg); reason != "" {
			return nil, fmt.Errorf("forbidden caddy main_config %q (%s)", mainCfg, reason)
		}
	}

	// 1. Validate managed paths and collect stat metadata + in-process streaming SHA-256 (O_NOFOLLOW|O_NONBLOCK)
	// ONLY on verified regular non-secret files (closes the stat -> sha256sum TOCTOU window).
	fileTypes := make(map[string]string, len(cfg.ManagedFiles))
	for _, p := range cfg.ManagedFiles {
		if !isCanonicalAbs(p) {
			return nil, fmt.Errorf("invalid caddy managed file path %q", p)
		}
		if reason := domain.CaddyForbiddenArtifactReason(p); reason != "" {
			return nil, fmt.Errorf("forbidden caddy managed file path %q (%s)", p, reason)
		}
		out, err := exec.Run(ctx, "/usr/bin/stat", "-c", "%F|%a|%U|%G|%n", "--", p)
		if err != nil {
			if isStatNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("stat caddy managed file %q: %w", p, err)
		}
		line := strings.TrimSpace(string(out))
		parts := strings.SplitN(line, "|", 5)
		if len(parts) != 5 {
			return nil, fmt.Errorf("malformed stat output for %q", p)
		}
		fileTypes[parts[4]] = parts[0]
		snap.Files[parts[4]] = domain.CaddyFileActual{
			Path:  parts[4],
			Mode:  domain.NormalizeFileMode(parts[1]),
			Owner: parts[2],
			Group: parts[3],
		}
	}

	for _, p := range cfg.ManagedFiles {
		entry, exists := snap.Files[p]
		if !exists {
			continue
		}
		if fileTypes[p] != "regular file" {
			return nil, fmt.Errorf("refusing sha256 on non-regular caddy managed path %q (type=%q)", p, fileTypes[p])
		}
		digest, err := hashFile(p)
		if err != nil {
			return nil, fmt.Errorf("hash caddy managed file %q: %w", p, err)
		}
		norm := strings.ToLower(strings.TrimSpace(digest))
		if !caddyCollectSHA256Re.MatchString(norm) {
			return nil, fmt.Errorf("invalid sha256 digest for caddy managed file %q", p)
		}
		entry.SHA256 = norm
		snap.Files[p] = entry
	}

	// 2. caddy validate --config <mainConfig> (records non-zero exit code without failing snapshot).
	if mainCfg != "" {
		if se, ok := exec.(StatusExecutor); ok {
			stdout, stderr, rc, err := se.RunWithStatus(ctx, "/usr/bin/caddy", "validate", "--config", mainCfg)
			if err != nil {
				return nil, fmt.Errorf("caddy validate: %w", err)
			}
			combined := strings.TrimSpace(string(stdout) + "\n" + string(stderr))
			snap.ValidateRC = &rc
			snap.ValidateOutput = domain.Redact(combined)
		} else {
			out, err := exec.Run(ctx, "/usr/bin/caddy", "validate", "--config", mainCfg)
			rc := 0
			msg := strings.TrimSpace(string(out))
			if err != nil {
				rc = 1
				msg = err.Error()
			}
			snap.ValidateRC = &rc
			snap.ValidateOutput = domain.Redact(msg)
		}
	}

	// 3. Optional public TLS cert expiration checks (strictly -noout -enddate, never private keys or -text).
	if now == nil {
		now = time.Now
	}
	nowUTC := now().UTC()
	for _, certPath := range cfg.TLSCerts {
		if !isCanonicalAbs(certPath) {
			return nil, fmt.Errorf("invalid caddy tls_certs path %q", certPath)
		}
		if reason := domain.CaddyForbiddenCertKeyReason(certPath); reason != "" {
			return nil, fmt.Errorf("forbidden caddy tls_certs path %q (%s)", certPath, reason)
		}
		out, err := exec.Run(ctx, "/usr/bin/openssl", "x509", "-noout", "-enddate", "-in", certPath)
		if err != nil {
			snap.TLSCerts[certPath] = domain.TLSCertActual{
				Path:  certPath,
				Error: domain.Redact(err.Error()),
			}
			continue
		}
		rawDate := strings.TrimSpace(string(out))
		exp, parseErr := domain.ParseOpenSSLNotAfter(rawDate)
		if parseErr != nil {
			snap.TLSCerts[certPath] = domain.TLSCertActual{
				Path:     certPath,
				NotAfter: domain.Redact(rawDate),
				Error:    parseErr.Error(),
			}
			continue
		}
		days := int(exp.Sub(nowUTC).Hours() / 24)
		snap.TLSCerts[certPath] = domain.TLSCertActual{
			Path:          certPath,
			NotAfter:      exp.Format(time.RFC3339),
			DaysRemaining: &days,
		}
	}

	return snap, nil
}
