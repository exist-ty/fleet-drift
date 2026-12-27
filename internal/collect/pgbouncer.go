package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

var userlistRoleNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

const (
	pgbouncerININame      = "pgbouncer.ini"
	pgbouncerHBAName      = "pgbouncer_hba.conf"
	pgbouncerUserlistName = "userlist.txt"
)

type pgbouncerFS struct {
	readFile         func(string) ([]byte, error)
	readUserlistMeta func(string) (lineCount int, roles []string, sha256Hex string, err error)
}

func defaultPgBouncerFS() pgbouncerFS {
	return pgbouncerFS{
		readFile:         readRegularNoFollowBounded,
		readUserlistMeta: readUserlistMetadataOnly,
	}
}

func readSafePgBouncerConfig(fs pgbouncerFS, filePath string) (string, error) {
	base := strings.ToLower(filepath.Base(filePath))
	if base != pgbouncerININame && base != pgbouncerHBAName {
		return "", fmt.Errorf("refusing to read non-allowlisted pgbouncer file %q", base)
	}
	raw, err := fs.readFile(filePath)
	if err != nil {
		return "", err
	}
	return domain.Redact(string(raw)), nil
}

// readUserlistMetadataOnly streams the userlist file line by line to compute
// its SHA-256 digest, non-comment line count, and role names (first column only).
// Every raw line buffer is zeroed immediately after extracting the role name;
// passwords and SCRAM verifiers are never retained, returned, or logged.
func readUserlistMetadataOnly(filePath string) (lineCount int, roles []string, sha256Hex string, err error) {
	if strings.ToLower(filepath.Base(filePath)) != pgbouncerUserlistName {
		return 0, nil, "", fmt.Errorf("refusing userlist metadata read on unexpected file %q", filepath.Base(filePath))
	}
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, nil, "", err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return 0, nil, "", err
	}
	if !info.Mode().IsRegular() {
		return 0, nil, "", fmt.Errorf("refusing userlist metadata read on non-regular file %q", filepath.Base(filePath))
	}

	hasher := sha256.New()
	reader := bufio.NewReader(f)
	for {
		line, rErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			hasher.Write(line)
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && trimmed[0] != '#' && trimmed[0] != ';' {
				lineCount++
				if role := extractFirstUserlistRole(trimmed); role != "" {
					roles = append(roles, role)
				}
			}
			clear(line)
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			return 0, nil, "", rErr
		}
	}
	slices.Sort(roles)
	return lineCount, roles, hex.EncodeToString(hasher.Sum(nil)), nil
}

func extractFirstUserlistRole(trimmed []byte) string {
	if len(trimmed) == 0 {
		return ""
	}
	var role string
	var rest []byte
	if trimmed[0] == '"' {
		afterOpen := trimmed[1:]
		idx := bytes.IndexByte(afterOpen, '"')
		if idx <= 0 {
			return ""
		}
		role = string(afterOpen[:idx])
		rest = afterOpen[idx+1:]
		// Require whitespace separator before the second (secret) field on the same line.
		if len(rest) == 0 || (rest[0] != ' ' && rest[0] != '\t') {
			return ""
		}
		rest = bytes.TrimSpace(rest)
	} else {
		idx := bytes.IndexAny(trimmed, " \t")
		if idx <= 0 {
			return ""
		}
		role = string(trimmed[:idx])
		rest = bytes.TrimSpace(trimmed[idx:])
	}
	// Strictly require a non-empty second field on the same line and never emit secret-like tokens.
	if len(rest) == 0 {
		return ""
	}
	if !userlistRoleNameRe.MatchString(role) {
		return ""
	}
	if strings.Contains(strings.ToLower(role), "scram-sha-256$") || domain.HasSecret(role) {
		return ""
	}
	return role
}

func collectPgBouncer(ctx context.Context, exec CommandExecutor, prof *Profile) (*domain.PgBouncerSnapshot, error) {
	return collectPgBouncerWithFS(ctx, exec, prof, defaultPgBouncerFS())
}

// collectPgBouncerWithFS gathers strictly metadata-safe PgBouncer state:
// stat/ls metadata, userlist line count + role names + sha256 digest only
// (never passwords or verifiers), stat-only for TLS files, and redacted
// contents only for pgbouncer.ini and pgbouncer_hba.conf.
func collectPgBouncerWithFS(ctx context.Context, exec CommandExecutor, prof *Profile, fs pgbouncerFS) (*domain.PgBouncerSnapshot, error) {
	snap := &domain.PgBouncerSnapshot{
		Stats: make(map[string]domain.FileStatMeta),
	}
	if prof == nil || prof.PgBouncer == nil {
		return snap, nil
	}
	cfg := prof.PgBouncer
	etcDir := strings.TrimRight(cfg.EtcDir, "/")
	if etcDir == "" {
		etcDir = "/etc/pgbouncer"
	}
	if !isCanonicalAbs(etcDir) {
		return nil, fmt.Errorf("invalid pgbouncer etc_dir %q", etcDir)
	}
	tlsDir := strings.TrimRight(cfg.TLSDir, "/")
	if tlsDir == "" {
		tlsDir = etcDir + "/tls"
	}
	if !isCanonicalAbs(tlsDir) {
		return nil, fmt.Errorf("invalid pgbouncer tls_dir %q", tlsDir)
	}

	iniPath := filepath.Join(etcDir, pgbouncerININame)
	hbaPath := filepath.Join(etcDir, pgbouncerHBAName)
	userlistPath := filepath.Join(etcDir, pgbouncerUserlistName)

	statPaths := []string{tlsDir, iniPath, hbaPath, userlistPath}
	for _, p := range cfg.TLSFiles {
		if !isCanonicalAbs(p) {
			return nil, fmt.Errorf("invalid pgbouncer tls file path %q", p)
		}
		statPaths = append(statPaths, p)
	}

	for _, p := range statPaths {
		out, err := exec.Run(ctx, "/usr/bin/stat", "-c", "%F|%a|%U|%G|%n", "--", p)
		if err != nil {
			if isStatNotExist(err) {
				snap.Stats[p] = domain.FileStatMeta{Path: p, Type: "MISSING"}
				continue
			}
			return nil, fmt.Errorf("stat %q: %w", p, err)
		}
		line := strings.TrimSpace(string(out))
		fields := strings.SplitN(line, "|", 5)
		if len(fields) != 5 {
			return nil, fmt.Errorf("malformed stat output for %q", p)
		}
		snap.Stats[fields[4]] = domain.FileStatMeta{
			Path:  fields[4],
			Type:  fields[0],
			Mode:  fields[1],
			Owner: fields[2],
			Group: fields[3],
		}
	}

	lsOut, err := exec.Run(ctx, "/usr/bin/ls", "-1", "--", etcDir)
	if err != nil {
		return nil, fmt.Errorf("list pgbouncer dir %q: %w", etcDir, err)
	}
	for _, ln := range strings.Split(string(lsOut), "\n") {
		name := strings.TrimSpace(ln)
		if name != "" {
			snap.EtcEntries = append(snap.EtcEntries, name)
		}
	}
	slices.Sort(snap.EtcEntries)

	if iniText, err := readSafePgBouncerConfig(fs, iniPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", pgbouncerININame, err)
		}
	} else {
		snap.INIText = iniText
	}
	if hbaText, err := readSafePgBouncerConfig(fs, hbaPath); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read %s: %w", pgbouncerHBAName, err)
		}
	} else {
		snap.HBAText = hbaText
	}

	// Metadata-only streaming scan for userlist.txt (count + role names + sha256; never passwords/hashes).
	if meta, ok := snap.Stats[userlistPath]; ok && meta.Type == "regular file" {
		readerFn := fs.readUserlistMeta
		if readerFn == nil {
			readerFn = readUserlistMetadataOnly
		}
		cnt, roles, sumHex, err := readerFn(userlistPath)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("inspect userlist metadata: %w", err)
			}
		} else {
			snap.UserlistLineCount = &cnt
			snap.UserlistRoles = roles
			snap.UserlistSHA256 = strings.ToLower(sumHex)
		}
	}

	return snap, nil
}
