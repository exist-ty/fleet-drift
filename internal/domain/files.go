package domain

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	filesSHA256Re       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	allowedVersionFlags = map[string]bool{
		"--version": true,
		"-v":        true,
		"-V":        true,
		"version":   true,
	}
)

// AuditedFileTarget declares one config/data file audited by metadata, SHA-256, JSON, or INI assertions.
type AuditedFileTarget struct {
	Path           string            `json:"path"`
	Owner          string            `json:"owner,omitempty"`
	Group          string            `json:"group,omitempty"`
	Mode           string            `json:"mode,omitempty"`
	PresenceOnly   bool              `json:"presence_only,omitempty"`
	ExpectedSHA256 string            `json:"expected_sha256,omitempty"`
	ExpectedJSON   map[string]any    `json:"expected_json,omitempty"`
	ExpectedINI    map[string]string `json:"expected_ini,omitempty"`
}

// DeclaredBinaryTarget declares one binary audited for metadata, executability, SHA-256, and version output.
type DeclaredBinaryTarget struct {
	Path                     string   `json:"path"`
	Owner                    string   `json:"owner,omitempty"`
	Group                    string   `json:"group,omitempty"`
	Mode                     string   `json:"mode,omitempty"`
	ExpectedSHA256           string   `json:"expected_sha256,omitempty"`
	VersionArgs              []string `json:"version_args,omitempty"`
	ExpectedVersionSubstring string   `json:"expected_version_substring,omitempty"`
}

// BackupFreshnessTarget declares freshness and sidecar checks for backups matching a glob inside a directory.
type BackupFreshnessTarget struct {
	Name                 string  `json:"name"`
	Dir                  string  `json:"dir"`
	Glob                 string  `json:"glob"`
	MaxAgeHours          float64 `json:"max_age_hours"`
	RequireSHA256Sidecar bool    `json:"require_sha256_sidecar,omitempty"`
}

// FilesTarget holds all declarative assertions for the files domain.
type FilesTarget struct {
	AuditedFiles     []AuditedFileTarget     `json:"audited_files,omitempty"`
	AbsentPaths      []string                `json:"absent_paths,omitempty"`
	DeclaredBinaries []DeclaredBinaryTarget  `json:"declared_binaries,omitempty"`
	BackupFreshness  []BackupFreshnessTarget `json:"backup_freshness,omitempty"`
}

// AuditedFileActual holds observed metadata and optional digest or parsed structured data (never raw file contents).
type AuditedFileActual struct {
	Path       string            `json:"path"`
	Exists     bool              `json:"exists"`
	Type       string            `json:"type,omitempty"`
	Owner      string            `json:"owner,omitempty"`
	Group      string            `json:"group,omitempty"`
	Mode       string            `json:"mode,omitempty"`
	SHA256     string            `json:"sha256,omitempty"`
	ParsedJSON map[string]any    `json:"parsed_json,omitempty"`
	ParsedINI  map[string]string `json:"parsed_ini,omitempty"`
	Error      string            `json:"error,omitempty"`
}

// DeclaredBinaryActual holds observed metadata, digest, and redacted version output for one binary.
type DeclaredBinaryActual struct {
	Path          string `json:"path"`
	Exists        bool   `json:"exists"`
	Type          string `json:"type,omitempty"`
	Owner         string `json:"owner,omitempty"`
	Group         string `json:"group,omitempty"`
	Mode          string `json:"mode,omitempty"`
	Executable    bool   `json:"executable,omitempty"`
	SHA256        string `json:"sha256,omitempty"`
	VersionOutput string `json:"version_output,omitempty"`
	Error         string `json:"error,omitempty"`
}

// BackupFreshnessActual holds observed newest-backup age and optional .sha256 sidecar presence.
type BackupFreshnessActual struct {
	Name             string  `json:"name"`
	Found            bool    `json:"found"`
	NewestFile       string  `json:"newest_file,omitempty"`
	AgeHours         float64 `json:"age_hours,omitempty"`
	HasSHA256Sidecar bool    `json:"has_sha256_sidecar,omitempty"`
	Error            string  `json:"error,omitempty"`
}

// FilesSnapshot is the read-only host snapshot for the files domain.
type FilesSnapshot struct {
	AuditedFiles     map[string]AuditedFileActual     `json:"audited_files,omitempty"`
	AbsentPaths      map[string]bool                  `json:"absent_paths,omitempty"`
	DeclaredBinaries map[string]DeclaredBinaryActual  `json:"declared_binaries,omitempty"`
	BackupFreshness  map[string]BackupFreshnessActual `json:"backup_freshness,omitempty"`
}

// IsAllowedVersionArgs strictly allowlists read-only version flags (max 2 args, non-empty per arg).
func IsAllowedVersionArgs(args []string) bool {
	if len(args) > 2 {
		return false
	}
	for _, a := range args {
		if a == "" || !allowedVersionFlags[a] {
			return false
		}
	}
	return true
}

// IsSafeFileGlob validates a single-directory filename glob (no slashes, backslashes, or "..").
func IsSafeFileGlob(glob string) bool {
	if glob == "" || strings.TrimSpace(glob) != glob {
		return false
	}
	if strings.ContainsAny(glob, "/\\\x00") || strings.Contains(glob, "..") {
		return false
	}
	_, err := path.Match(glob, "probe")
	return err == nil
}

// ParseSimpleINI parses KEY=VALUE lines (skipping blanks and #/; comments) with optional [section] prefixing.
func ParseSimpleINI(text string) map[string]string {
	out := make(map[string]string)
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		if section != "" {
			key = section + "." + key
		}
		out[key] = strings.TrimSpace(v)
	}
	return out
}

func checkSensitiveJSONKeys(label, prefix string, obj map[string]any, add func(string, string)) {
	for k, v := range obj {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		if IsSensitiveKey(k) {
			add(label, fmt.Sprintf("expected_json must not declare sensitive key %q", path))
			continue
		}
		switch nested := v.(type) {
		case map[string]any:
			checkSensitiveJSONKeys(label, path, nested, add)
		case []any:
			for _, item := range nested {
				if m, ok := item.(map[string]any); ok {
					checkSensitiveJSONKeys(label, path, m, add)
				}
			}
		}
	}
}

// ValidateFiles validates paths, SHA-256 digests, modes, version args, globs, and uniqueness for FilesTarget.
func ValidateFiles(target *FilesTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainFiles, Target: t, Message: msg})
	}

	seenAudited := make(map[string]bool, len(target.AuditedFiles))
	for _, f := range target.AuditedFiles {
		label := f.Path
		if label == "" {
			label = "<empty>"
		}
		if !isCanonicalAbsPath(f.Path) {
			add(label, fmt.Sprintf("audited_files path must be a canonical absolute path (got %q)", f.Path))
		} else if seenAudited[f.Path] {
			add(label, "duplicate audited_files path")
		}
		seenAudited[f.Path] = true
		validateFileMeta(label, f.Owner, f.Group, f.Mode, add)
		if f.ExpectedSHA256 != "" && !filesSHA256Re.MatchString(f.ExpectedSHA256) {
			add(label, fmt.Sprintf("expected_sha256 must be lowercase 64-hex (got %q)", f.ExpectedSHA256))
		}
		checkSensitiveJSONKeys(label, "", f.ExpectedJSON, add)
		for k := range f.ExpectedINI {
			if IsSensitiveKey(k) {
				add(label, fmt.Sprintf("expected_ini must not declare sensitive key %q", k))
			}
		}
	}

	seenAbsent := make(map[string]bool, len(target.AbsentPaths))
	for _, p := range target.AbsentPaths {
		label := p
		if label == "" {
			label = "<empty>"
		}
		if !isCanonicalAbsPath(p) {
			add(label, fmt.Sprintf("absent_paths entry must be a canonical absolute path (got %q)", p))
		} else if seenAbsent[p] {
			add(label, "duplicate absent_paths entry")
		}
		seenAbsent[p] = true
	}

	seenBins := make(map[string]bool, len(target.DeclaredBinaries))
	for _, b := range target.DeclaredBinaries {
		label := b.Path
		if label == "" {
			label = "<empty>"
		}
		if !isCanonicalAbsPath(b.Path) {
			add(label, fmt.Sprintf("declared_binaries path must be a canonical absolute path (got %q)", b.Path))
		} else if seenBins[b.Path] {
			add(label, "duplicate declared_binaries path")
		}
		seenBins[b.Path] = true
		validateFileMeta(label, b.Owner, b.Group, b.Mode, add)
		if b.ExpectedSHA256 != "" && !filesSHA256Re.MatchString(b.ExpectedSHA256) {
			add(label, fmt.Sprintf("expected_sha256 must be lowercase 64-hex (got %q)", b.ExpectedSHA256))
		}
		if len(b.VersionArgs) > 0 && !IsAllowedVersionArgs(b.VersionArgs) {
			add(label, fmt.Sprintf("version_args contains non-allowlisted or invalid flags: %v", b.VersionArgs))
		}
	}

	seenBackups := make(map[string]bool, len(target.BackupFreshness))
	for _, bf := range target.BackupFreshness {
		label := bf.Name
		if strings.TrimSpace(label) == "" {
			label = "<empty>"
			add(label, "backup_freshness name must be non-empty")
		} else if seenBackups[bf.Name] {
			add(label, "duplicate backup_freshness name")
		}
		seenBackups[bf.Name] = true
		if !isCanonicalAbsPath(bf.Dir) {
			add(label, fmt.Sprintf("backup_freshness dir must be a canonical absolute path (got %q)", bf.Dir))
		}
		if !IsSafeFileGlob(bf.Glob) {
			add(label, fmt.Sprintf("backup_freshness glob is invalid or unsafe (got %q)", bf.Glob))
		}
		if math.IsNaN(bf.MaxAgeHours) || math.IsInf(bf.MaxAgeHours, 0) || bf.MaxAgeHours <= 0 {
			add(label, fmt.Sprintf("backup_freshness max_age_hours must be > 0 (got %v)", bf.MaxAgeHours))
		}
	}

	return issues
}

func canonicalJSONEqual(want, got map[string]any) (bool, string, string) {
	wb, werr := json.Marshal(want)
	gb, gerr := json.Marshal(got)
	if werr != nil || gerr != nil {
		return false, fmt.Sprintf("marshal_error:%v", werr), fmt.Sprintf("marshal_error:%v", gerr)
	}
	return string(wb) == string(gb), string(wb), string(gb)
}

// CompareFiles compares declarative files targets against a read-only host snapshot.
func CompareFiles(target *FilesTarget, actual *FilesSnapshot) DomainResult {
	res := DomainResult{Domain: DomainFiles, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "files", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	// 1. Audited files
	for _, f := range target.AuditedFiles {
		act, ok := actual.AuditedFiles[f.Path]
		if !ok {
			addDiff(&res, "audited_files", f.Path, "exists", "missing", "present", "<missing>")
			continue
		}
		if act.Error != "" {
			addDiff(&res, "audited_files", f.Path, "collect", "failed", "ok", act.Error)
			continue
		}
		if !act.Exists {
			addDiff(&res, "audited_files", f.Path, "exists", "missing", "present", "<missing>")
			continue
		}
		clean := true
		if act.Type != "" && act.Type != "regular file" {
			addDiff(&res, "audited_files", f.Path, "type", "drifted", "regular file", act.Type)
			clean = false
		}
		if f.Owner != "" && act.Owner != f.Owner {
			addDiff(&res, "audited_files", f.Path, "owner", "drifted", f.Owner, act.Owner)
			clean = false
		}
		if f.Group != "" && act.Group != f.Group {
			addDiff(&res, "audited_files", f.Path, "group", "drifted", f.Group, act.Group)
			clean = false
		}
		if f.Mode != "" {
			wantMode := NormalizeFileMode(f.Mode)
			gotMode := NormalizeFileMode(act.Mode)
			if gotMode != wantMode {
				addDiff(&res, "audited_files", f.Path, "mode", "drifted", wantMode, gotMode)
				clean = false
			}
		}
		if !f.PresenceOnly {
			if f.ExpectedSHA256 != "" {
				wantSHA := strings.ToLower(f.ExpectedSHA256)
				gotSHA := strings.ToLower(act.SHA256)
				if gotSHA == "" {
					addDiff(&res, "audited_files", f.Path, "sha256", "missing", wantSHA, "<missing>")
					clean = false
				} else if gotSHA != wantSHA {
					addDiff(&res, "audited_files", f.Path, "sha256", "drifted", wantSHA, gotSHA)
					clean = false
				}
			}
			if len(f.ExpectedJSON) > 0 {
				if act.ParsedJSON == nil {
					addDiff(&res, "audited_files", f.Path, "json", "missing", "object", "<missing>")
					clean = false
				} else if ok, wantStr, gotStr := canonicalJSONEqual(f.ExpectedJSON, act.ParsedJSON); !ok {
					addDiff(&res, "audited_files", f.Path, "json", "drifted", wantStr, gotStr)
					clean = false
				}
			}
			if len(f.ExpectedINI) > 0 {
				for _, k := range slices.Sorted(maps.Keys(f.ExpectedINI)) {
					gotVal, exists := act.ParsedINI[k]
					if !exists {
						addDiff(&res, "audited_files", f.Path, "ini:"+k, "missing", f.ExpectedINI[k], "<missing>")
						clean = false
					} else if gotVal != f.ExpectedINI[k] {
						addDiff(&res, "audited_files", f.Path, "ini:"+k, "drifted", f.ExpectedINI[k], gotVal)
						clean = false
					}
				}
			}
		}
		if clean {
			res.Matched++
		}
	}

	// 2. Absent paths
	for _, p := range target.AbsentPaths {
		present, ok := actual.AbsentPaths[p]
		if !ok {
			addDiff(&res, "absent_paths", p, "collect", "missing", "checked", "<missing>")
		} else if present {
			addDiff(&res, "absent_paths", p, "exists", "unexpected", "absent", "present")
		} else {
			res.Matched++
		}
	}

	// 3. Declared binaries
	for _, b := range target.DeclaredBinaries {
		act, ok := actual.DeclaredBinaries[b.Path]
		if !ok {
			addDiff(&res, "declared_binaries", b.Path, "exists", "missing", "present", "<missing>")
			continue
		}
		if act.Error != "" {
			addDiff(&res, "declared_binaries", b.Path, "collect", "failed", "ok", act.Error)
			continue
		}
		if !act.Exists {
			addDiff(&res, "declared_binaries", b.Path, "exists", "missing", "present", "<missing>")
			continue
		}
		clean := true
		if act.Type != "" && act.Type != "regular file" {
			addDiff(&res, "declared_binaries", b.Path, "type", "drifted", "regular file", act.Type)
			clean = false
		}
		if !act.Executable {
			addDiff(&res, "declared_binaries", b.Path, "executable", "drifted", "true", "false")
			clean = false
		}
		if b.Owner != "" && act.Owner != b.Owner {
			addDiff(&res, "declared_binaries", b.Path, "owner", "drifted", b.Owner, act.Owner)
			clean = false
		}
		if b.Group != "" && act.Group != b.Group {
			addDiff(&res, "declared_binaries", b.Path, "group", "drifted", b.Group, act.Group)
			clean = false
		}
		if b.Mode != "" {
			wantMode := NormalizeFileMode(b.Mode)
			gotMode := NormalizeFileMode(act.Mode)
			if gotMode != wantMode {
				addDiff(&res, "declared_binaries", b.Path, "mode", "drifted", wantMode, gotMode)
				clean = false
			}
		}
		if b.ExpectedSHA256 != "" {
			wantSHA := strings.ToLower(b.ExpectedSHA256)
			gotSHA := strings.ToLower(act.SHA256)
			if gotSHA == "" {
				addDiff(&res, "declared_binaries", b.Path, "sha256", "missing", wantSHA, "<missing>")
				clean = false
			} else if gotSHA != wantSHA {
				addDiff(&res, "declared_binaries", b.Path, "sha256", "drifted", wantSHA, gotSHA)
				clean = false
			}
		}
		if b.ExpectedVersionSubstring != "" {
			if act.VersionOutput == "" {
				addDiff(&res, "declared_binaries", b.Path, "version", "missing", b.ExpectedVersionSubstring, "<missing>")
				clean = false
			} else if !strings.Contains(act.VersionOutput, b.ExpectedVersionSubstring) {
				addDiff(&res, "declared_binaries", b.Path, "version", "drifted", b.ExpectedVersionSubstring, act.VersionOutput)
				clean = false
			}
		}
		if clean {
			res.Matched++
		}
	}

	// 4. Backup freshness
	for _, bf := range target.BackupFreshness {
		act, ok := actual.BackupFreshness[bf.Name]
		if !ok {
			addDiff(&res, "backup_freshness", bf.Name, "exists", "missing", "present", "<missing>")
			continue
		}
		if act.Error != "" {
			addDiff(&res, "backup_freshness", bf.Name, "collect", "failed", "ok", act.Error)
			continue
		}
		if !act.Found {
			addDiff(&res, "backup_freshness", bf.Name, "found", "missing", "present", "<missing>")
			continue
		}
		clean := true
		if math.IsNaN(act.AgeHours) || math.IsInf(act.AgeHours, 0) || act.AgeHours < 0 || act.AgeHours >= bf.MaxAgeHours {
			addDiff(&res, "backup_freshness", bf.Name, "age_hours", "drifted",
				fmt.Sprintf("0<=age<%.2f", bf.MaxAgeHours),
				strconv.FormatFloat(act.AgeHours, 'f', 2, 64))
			clean = false
		}
		if bf.RequireSHA256Sidecar && !act.HasSHA256Sidecar {
			addDiff(&res, "backup_freshness", bf.Name, "sha256_sidecar", "missing", "present", "<missing>")
			clean = false
		}
		if clean {
			res.Matched++
		}
	}

	res.ComputeStatus()
	return res
}
