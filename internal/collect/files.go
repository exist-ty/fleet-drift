package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

const (
	maxAuditedConfigBytes  int64 = 1 << 20   // 1 MiB cap for audited config files.
	maxDeclaredBinaryBytes int64 = 256 << 20 // 256 MiB cap for declared binaries.
	maxVersionOutputBytes        = 4096
)

func hashRegularFileNoFollow(filePath string, maxBytes int64) (digest string, err error) {
	f, err := os.OpenFile(filePath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = cerr
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("refusing to hash non-regular file %q", filePath)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("file %q exceeds %d byte hash limit", filePath, maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func fileTypeString(mode os.FileMode) string {
	switch {
	case mode.IsRegular():
		return "regular file"
	case mode.IsDir():
		return "directory"
	case mode&os.ModeSymlink != 0:
		return "symbolic link"
	case mode&os.ModeNamedPipe != 0:
		return "fifo"
	case mode&os.ModeSocket != 0:
		return "socket"
	case mode&os.ModeDevice != 0:
		return "device"
	default:
		return "other"
	}
}

func formatFileMode(m os.FileMode) string {
	bits := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		bits |= 0o1000
	}
	return fmt.Sprintf("%04o", bits)
}

func lookupUserGroup(info os.FileInfo) (string, string) {
	statT, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}
	uidStr := strconv.FormatUint(uint64(statT.Uid), 10)
	gidStr := strconv.FormatUint(uint64(statT.Gid), 10)
	owner := uidStr
	if u, err := user.LookupId(uidStr); err == nil && u.Username != "" {
		owner = u.Username
	}
	group := gidStr
	if g, err := user.LookupGroupId(gidStr); err == nil && g.Name != "" {
		group = g.Name
	}
	return owner, group
}

func checkBinarySafe(info os.FileInfo, expectedUID uint32) error {
	if !info.Mode().IsRegular() {
		return fmt.Errorf("binary is not a regular file (type=%s)", fileTypeString(info.Mode()))
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("binary is not executable (mode=%04o)", info.Mode().Perm())
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("binary must not be group- or world-writable (mode=%04o)", info.Mode().Perm())
	}
	statT, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("unable to inspect binary ownership")
	}
	if statT.Uid != expectedUID {
		return fmt.Errorf("binary must be owned by uid %d (got %d)", expectedUID, statT.Uid)
	}
	return nil
}

func redactAnyValue(v any, sensitiveParent bool) any {
	switch t := v.(type) {
	case string:
		if sensitiveParent {
			return "<REDACTED>"
		}
		return domain.Redact(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			isSens := sensitiveParent || domain.IsSensitiveKey(k)
			switch val.(type) {
			case map[string]any, []any:
				out[k] = redactAnyValue(val, isSens)
			default:
				if isSens && val != nil {
					out[k] = "<REDACTED>"
				} else {
					out[k] = redactAnyValue(val, false)
				}
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = redactAnyValue(item, sensitiveParent)
		}
		return out
	default:
		if sensitiveParent && v != nil {
			return "<REDACTED>"
		}
		return v
	}
}

func collectFiles(ctx context.Context, exec CommandExecutor, prof *Profile, now func() time.Time) (*domain.FilesSnapshot, error) {
	return collectFilesWithUID(ctx, exec, prof, now, 0)
}

func collectFilesWithUID(ctx context.Context, exec CommandExecutor, prof *Profile, now func() time.Time, expectedUID uint32) (*domain.FilesSnapshot, error) {
	snap := &domain.FilesSnapshot{
		AuditedFiles:     make(map[string]domain.AuditedFileActual),
		AbsentPaths:      make(map[string]bool),
		DeclaredBinaries: make(map[string]domain.DeclaredBinaryActual),
		BackupFreshness:  make(map[string]domain.BackupFreshnessActual),
	}
	if prof == nil || prof.Files == nil {
		return snap, nil
	}
	cfg := prof.Files
	if now == nil {
		now = time.Now
	}

	// 1. Audited files (metadata, optional SHA-256, optional parsed JSON/INI — never raw contents).
	for _, af := range cfg.AuditedFiles {
		act := domain.AuditedFileActual{Path: af.Path}
		if !isCanonicalAbs(af.Path) {
			act.Error = fmt.Sprintf("invalid audited file path %q", af.Path)
			snap.AuditedFiles[af.Path] = act
			continue
		}
		info, err := os.Lstat(af.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				act.Exists = false
			} else {
				act.Error = domain.Redact(err.Error())
			}
			snap.AuditedFiles[af.Path] = act
			continue
		}
		act.Exists = true
		act.Type = fileTypeString(info.Mode())
		act.Mode = formatFileMode(info.Mode())
		act.Owner, act.Group = lookupUserGroup(info)

		if af.Hash {
			digest, hErr := hashRegularFileNoFollow(af.Path, maxAuditedConfigBytes)
			if hErr != nil {
				act.Error = domain.Redact(hErr.Error())
				snap.AuditedFiles[af.Path] = act
				continue
			}
			act.SHA256 = digest
		}
		if af.ParseJSON || af.ParseINI {
			data, rErr := readRegularNoFollowBounded(af.Path)
			if rErr != nil {
				act.Error = domain.Redact(rErr.Error())
				snap.AuditedFiles[af.Path] = act
				continue
			}
			if af.ParseJSON {
				var parsed map[string]any
				if jErr := json.Unmarshal(data, &parsed); jErr != nil {
					act.Error = domain.Redact(fmt.Sprintf("parse json: %v", jErr))
					snap.AuditedFiles[af.Path] = act
					continue
				}
				if redacted, ok := redactAnyValue(parsed, false).(map[string]any); ok {
					act.ParsedJSON = redacted
				}
			}
			if af.ParseINI {
				rawINI := domain.ParseSimpleINI(string(data))
				redactedINI := make(map[string]string, len(rawINI))
				for k, v := range rawINI {
					if domain.IsSensitiveKey(k) && v != "" {
						redactedINI[k] = "<REDACTED>"
					} else {
						redactedINI[k] = domain.Redact(v)
					}
				}
				act.ParsedINI = redactedINI
			}
		}
		snap.AuditedFiles[af.Path] = act
	}

	// 2. Absent paths (true = unexpectedly present, including symlinks).
	for _, p := range cfg.AbsentPaths {
		if !isCanonicalAbs(p) {
			return nil, fmt.Errorf("invalid absent_paths entry %q", p)
		}
		_, err := os.Lstat(p)
		if err == nil {
			snap.AbsentPaths[p] = true
			continue
		}
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
			snap.AbsentPaths[p] = false
			continue
		}
		return nil, fmt.Errorf("stat absent path %q: %w", p, err)
	}

	// 3. Declared binaries (metadata, optional SHA-256, optional allowlisted version probe after safety checks).
	for _, bin := range cfg.DeclaredBinaries {
		act := domain.DeclaredBinaryActual{Path: bin.Path}
		if !isCanonicalAbs(bin.Path) {
			act.Error = fmt.Sprintf("invalid declared binary path %q", bin.Path)
			snap.DeclaredBinaries[bin.Path] = act
			continue
		}
		info, err := os.Lstat(bin.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				act.Exists = false
			} else {
				act.Error = domain.Redact(err.Error())
			}
			snap.DeclaredBinaries[bin.Path] = act
			continue
		}
		act.Exists = true
		act.Type = fileTypeString(info.Mode())
		act.Mode = formatFileMode(info.Mode())
		act.Owner, act.Group = lookupUserGroup(info)
		act.Executable = info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0

		if bin.Hash {
			digest, hErr := hashRegularFileNoFollow(bin.Path, maxDeclaredBinaryBytes)
			if hErr != nil {
				act.Error = domain.Redact(hErr.Error())
				snap.DeclaredBinaries[bin.Path] = act
				continue
			}
			act.SHA256 = digest
		}
		if len(bin.VersionArgs) > 0 {
			if !domain.IsAllowedVersionArgs(bin.VersionArgs) {
				act.Error = fmt.Sprintf("disallowed version_args: %v", bin.VersionArgs)
				snap.DeclaredBinaries[bin.Path] = act
				continue
			}
			if sErr := checkBinarySafe(info, expectedUID); sErr != nil {
				act.Error = domain.Redact(sErr.Error())
				snap.DeclaredBinaries[bin.Path] = act
				continue
			}
			out, rErr := exec.Run(ctx, bin.Path, bin.VersionArgs...)
			if rErr != nil {
				act.Error = domain.Redact(rErr.Error())
				snap.DeclaredBinaries[bin.Path] = act
				continue
			}
			if len(out) > maxVersionOutputBytes {
				out = out[:maxVersionOutputBytes]
			}
			act.VersionOutput = domain.Redact(strings.TrimSpace(string(out)))
		}
		snap.DeclaredBinaries[bin.Path] = act
	}

	// 4. Backup freshness (newest matching regular file + optional .sha256 regular-file sidecar).
	nowUTC := now().UTC()
	for _, bf := range cfg.BackupFreshness {
		act := domain.BackupFreshnessActual{Name: bf.Name}
		if !isCanonicalAbs(bf.Dir) || !domain.IsSafeFileGlob(bf.Glob) {
			act.Error = fmt.Sprintf("invalid backup_freshness dir=%q glob=%q", bf.Dir, bf.Glob)
			snap.BackupFreshness[bf.Name] = act
			continue
		}
		dirInfo, dirErr := os.Lstat(bf.Dir)
		if dirErr != nil {
			act.Error = domain.Redact(dirErr.Error())
			snap.BackupFreshness[bf.Name] = act
			continue
		}
		if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
			act.Error = fmt.Sprintf("backup_freshness dir %q must be a real non-symlink directory", bf.Dir)
			snap.BackupFreshness[bf.Name] = act
			continue
		}
		entries, err := os.ReadDir(bf.Dir)
		if err != nil {
			act.Error = domain.Redact(err.Error())
			snap.BackupFreshness[bf.Name] = act
			continue
		}
		var (
			found      bool
			newestName string
			newestPath string
			newestTime time.Time
			statErr    error
		)
		for _, entry := range entries {
			matched, mErr := filepath.Match(bf.Glob, entry.Name())
			if mErr != nil {
				act.Error = domain.Redact(mErr.Error())
				break
			}
			if !matched {
				continue
			}
			full := filepath.Join(bf.Dir, entry.Name())
			info, sErr := os.Lstat(full)
			if sErr != nil {
				if !errors.Is(sErr, os.ErrNotExist) {
					statErr = sErr
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			mt := info.ModTime().UTC()
			if !found || mt.After(newestTime) || (mt.Equal(newestTime) && entry.Name() > newestName) {
				found = true
				newestName = entry.Name()
				newestPath = full
				newestTime = mt
			}
		}
		if act.Error != "" {
			snap.BackupFreshness[bf.Name] = act
			continue
		}
		if !found {
			if statErr != nil {
				act.Error = domain.Redact(statErr.Error())
			}
			snap.BackupFreshness[bf.Name] = act
			continue
		}
		act.Found = true
		act.NewestFile = newestPath
		act.AgeHours = nowUTC.Sub(newestTime).Hours()
		if bf.RequireSHA256Sidecar {
			sInfo, sErr := os.Lstat(newestPath + ".sha256")
			if sErr == nil && sInfo.Mode().IsRegular() {
				act.HasSHA256Sidecar = true
			} else if sErr != nil && !errors.Is(sErr, os.ErrNotExist) {
				act.Error = domain.Redact(sErr.Error())
			}
		}
		snap.BackupFreshness[bf.Name] = act
	}

	return snap, nil
}
