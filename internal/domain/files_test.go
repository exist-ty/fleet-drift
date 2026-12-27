package domain

import (
	"math"
	"strings"
	"testing"
)

func TestFilesDomainRegistered(t *testing.T) {
	all := AllDomains()
	if len(all) != 10 {
		t.Fatalf("expected 10 domains, got %d: %v", len(all), all)
	}
	if d, err := ParseDomain("files"); err != nil || d != DomainFiles {
		t.Fatalf("ParseDomain(files) = %q, %v", d, err)
	}
	if _, err := ParseDomain("nonexistent"); err == nil || !strings.Contains(err.Error(), "files") {
		t.Fatalf("expected ParseDomain error listing files, got %v", err)
	}
}

func TestIsAllowedVersionArgsAndSafeGlob(t *testing.T) {
	for _, okArgs := range [][]string{
		nil,
		{},
		{"--version"},
		{"-v"},
		{"-V"},
		{"version"},
		{"version", "--version"},
	} {
		if !IsAllowedVersionArgs(okArgs) {
			t.Errorf("expected IsAllowedVersionArgs(%v) = true", okArgs)
		}
	}
	for _, badArgs := range [][]string{
		{""},
		{"--exec=id"},
		{"-c"},
		{"--version", "extra"},
		{"version", "version", "version"},
		{" --version "},
	} {
		if IsAllowedVersionArgs(badArgs) {
			t.Errorf("expected IsAllowedVersionArgs(%v) = false", badArgs)
		}
	}

	for _, okGlob := range []string{"*.tar.zst", "db-*.dump", "backup_[0-9].sql"} {
		if !IsSafeFileGlob(okGlob) {
			t.Errorf("expected IsSafeFileGlob(%q) = true", okGlob)
		}
	}
	for _, badGlob := range []string{"", " ", "*.tar/../x", "sub/*.dump", `sub\*.dump`, "[unclosed", "a..b"} {
		if IsSafeFileGlob(badGlob) {
			t.Errorf("expected IsSafeFileGlob(%q) = false", badGlob)
		}
	}
}

func TestParseSimpleINI(t *testing.T) {
	raw := `
# top comment
; semicolon comment
mode = prod

[database]
host = 127.0.0.1
port = 5432
ignored line without equals
= empty key
`
	got := ParseSimpleINI(raw)
	if got["mode"] != "prod" || got["database.host"] != "127.0.0.1" || got["database.port"] != "5432" || len(got) != 3 {
		t.Fatalf("unexpected ParseSimpleINI output: %#v", got)
	}
}

func TestValidateFiles(t *testing.T) {
	validSHA := strings.Repeat("a1", 32)
	valid := &FilesTarget{
		AuditedFiles: []AuditedFileTarget{
			{Path: "/etc/app/config.json", Owner: "root", Group: "root", Mode: "0640", ExpectedSHA256: validSHA},
			{Path: "/etc/app/present.flag", PresenceOnly: true},
		},
		AbsentPaths: []string{"/etc/app/shadow.conf"},
		DeclaredBinaries: []DeclaredBinaryTarget{
			{Path: "/usr/local/bin/tool", Owner: "root", Group: "root", Mode: "0755", ExpectedSHA256: validSHA, VersionArgs: []string{"--version"}, ExpectedVersionSubstring: "1.2"},
		},
		BackupFreshness: []BackupFreshnessTarget{
			{Name: "pg_base", Dir: "/var/backups/pg", Glob: "*.tar.zst", MaxAgeHours: 26, RequireSHA256Sidecar: true},
		},
	}
	if issues := ValidateFiles(valid); len(issues) != 0 {
		t.Fatalf("expected valid FilesTarget, got issues: %v", issues)
	}

	upperSHA := strings.Repeat("A1", 32)
	bad := &FilesTarget{
		AuditedFiles: []AuditedFileTarget{
			{Path: "relative/config.json", Owner: "root", Mode: "0999", ExpectedSHA256: upperSHA},
			{Path: "/etc/app/dup.conf"},
			{Path: "/etc/app/dup.conf"},
			{Path: "/etc/../etc/escape.conf"},
		},
		AbsentPaths: []string{"rel/path", "/etc/x", "/etc/x"},
		DeclaredBinaries: []DeclaredBinaryTarget{
			{Path: "/usr/local/bin/b", ExpectedSHA256: "short", VersionArgs: []string{"-c"}},
			{Path: "/usr/local/bin/b", Mode: "077777"},
		},
		BackupFreshness: []BackupFreshnessTarget{
			{Name: "", Dir: "relative", Glob: "sub/*.tar", MaxAgeHours: 0},
			{Name: "dup", Dir: "/var/b", Glob: "*.tar", MaxAgeHours: -1},
			{Name: "dup", Dir: "/var/b", Glob: "*.tar", MaxAgeHours: math.NaN()},
			{Name: "inf", Dir: "/var/b", Glob: "*.tar", MaxAgeHours: math.Inf(1)},
		},
	}
	issues := ValidateFiles(bad)
	if len(issues) < 15 {
		t.Fatalf("expected >= 15 validation issues, got %d: %v", len(issues), issues)
	}
}

func TestCompareFilesAllSections(t *testing.T) {
	validSHA := strings.Repeat("0f", 32)
	otherSHA := strings.Repeat("ff", 32)

	target := &FilesTarget{
		AuditedFiles: []AuditedFileTarget{
			{
				Path:           "/etc/app/settings.json",
				Owner:          "root",
				Group:          "root",
				Mode:           "0640",
				ExpectedSHA256: validSHA,
				ExpectedJSON:   map[string]any{"b": 2, "a": map[string]any{"nested": true}},
			},
			{
				Path:        "/etc/app/app.ini",
				Owner:       "root",
				Group:       "root",
				Mode:        "0644",
				ExpectedINI: map[string]string{"mode": "prod", "workers": "4"},
			},
			{
				Path:         "/etc/app/marker",
				PresenceOnly: true,
			},
		},
		AbsentPaths: []string{"/etc/app/dropin-shadow.conf"},
		DeclaredBinaries: []DeclaredBinaryTarget{
			{
				Path:                     "/usr/local/bin/appctl",
				Owner:                    "root",
				Group:                    "root",
				Mode:                     "0755",
				ExpectedSHA256:           validSHA,
				VersionArgs:              []string{"--version"},
				ExpectedVersionSubstring: "appctl 2.4",
			},
		},
		BackupFreshness: []BackupFreshnessTarget{
			{Name: "nightly", Dir: "/var/backups/app", Glob: "*.tar.zst", MaxAgeHours: 24, RequireSHA256Sidecar: true},
		},
	}

	cleanSnap := &FilesSnapshot{
		AuditedFiles: map[string]AuditedFileActual{
			"/etc/app/settings.json": {
				Path:       "/etc/app/settings.json",
				Exists:     true,
				Type:       "regular file",
				Owner:      "root",
				Group:      "root",
				Mode:       "640",
				SHA256:     validSHA,
				ParsedJSON: map[string]any{"a": map[string]any{"nested": true}, "b": float64(2)},
			},
			"/etc/app/app.ini": {
				Path:      "/etc/app/app.ini",
				Exists:    true,
				Type:      "regular file",
				Owner:     "root",
				Group:     "root",
				Mode:      "0644",
				ParsedINI: map[string]string{"mode": "prod", "workers": "4", "extra": "ok"},
			},
			"/etc/app/marker": {
				Path:   "/etc/app/marker",
				Exists: true,
				Type:   "regular file",
				SHA256: otherSHA, // ignored when PresenceOnly is true
			},
		},
		AbsentPaths: map[string]bool{"/etc/app/dropin-shadow.conf": false},
		DeclaredBinaries: map[string]DeclaredBinaryActual{
			"/usr/local/bin/appctl": {
				Path:          "/usr/local/bin/appctl",
				Exists:        true,
				Type:          "regular file",
				Owner:         "root",
				Group:         "root",
				Mode:          "0755",
				Executable:    true,
				SHA256:        validSHA,
				VersionOutput: "appctl 2.4.1 linux/amd64",
			},
		},
		BackupFreshness: map[string]BackupFreshnessActual{
			"nightly": {Name: "nightly", Found: true, NewestFile: "/var/backups/app/2026-12-27.tar.zst", AgeHours: 3.5, HasSHA256Sidecar: true},
		},
	}

	cleanRes := CompareFiles(target, cleanSnap)
	if cleanRes.HasDrift() || cleanRes.SyncStatus != SyncSynced || cleanRes.HealthStatus != HealthHealthy || cleanRes.Matched != 6 {
		t.Fatalf("expected clean Synced/Healthy with 6 matched, got %+v", cleanRes)
	}

	// Nil snapshot -> SyncUnknown / HealthUnknown.
	nilRes := CompareFiles(target, nil)
	if nilRes.SyncStatus != SyncUnknown || nilRes.HealthStatus != HealthUnknown {
		t.Fatalf("expected Unknown/Unknown for nil snapshot, got %+v", nilRes)
	}

	// Drifted / failed / unexpected / stale / missing sidecar.
	driftedSnap := &FilesSnapshot{
		AuditedFiles: map[string]AuditedFileActual{
			"/etc/app/settings.json": {
				Path:       "/etc/app/settings.json",
				Exists:     true,
				Type:       "regular file",
				Owner:      "nobody",
				Group:      "root",
				Mode:       "0666",
				SHA256:     otherSHA,
				ParsedJSON: map[string]any{"b": 999},
			},
			"/etc/app/app.ini": {
				Path:      "/etc/app/app.ini",
				Exists:    true,
				Type:      "regular file",
				Owner:     "root",
				Group:     "root",
				Mode:      "0644",
				ParsedINI: map[string]string{"mode": "staging"},
			},
			"/etc/app/marker": {
				Path:  "/etc/app/marker",
				Error: "permission denied",
			},
		},
		AbsentPaths: map[string]bool{"/etc/app/dropin-shadow.conf": true},
		DeclaredBinaries: map[string]DeclaredBinaryActual{
			"/usr/local/bin/appctl": {
				Path:          "/usr/local/bin/appctl",
				Exists:        true,
				Type:          "regular file",
				Owner:         "root",
				Group:         "root",
				Mode:          "0644",
				Executable:    false,
				SHA256:        otherSHA,
				VersionOutput: "appctl 1.0.0",
			},
		},
		BackupFreshness: map[string]BackupFreshnessActual{
			"nightly": {Name: "nightly", Found: true, NewestFile: "/var/backups/app/old.tar.zst", AgeHours: 24.0, HasSHA256Sidecar: false},
		},
	}
	driftRes := CompareFiles(target, driftedSnap)
	if driftRes.SyncStatus != SyncOutOfSync || driftRes.HealthStatus != HealthDegraded {
		t.Fatalf("expected OutOfSync/Degraded, got %s/%s", driftRes.SyncStatus, driftRes.HealthStatus)
	}
	if len(driftRes.Diffs) < 13 {
		t.Fatalf("expected >= 13 diffs across drifted sections, got %d: %+v", len(driftRes.Diffs), driftRes.Diffs)
	}

	// Backup age boundary: negative age fails.
	negAge := *cleanSnap
	negAge.BackupFreshness = map[string]BackupFreshnessActual{
		"nightly": {Name: "nightly", Found: true, AgeHours: -0.5, HasSHA256Sidecar: true},
	}
	if res := CompareFiles(target, &negAge); !res.HasDrift() {
		t.Fatalf("expected negative backup AgeHours to drift")
	}

	// Unchecked absent_paths entry must fail closed (missing diff, not false-green Matched).
	uncheckedRes := CompareFiles(&FilesTarget{
		AbsentPaths: []string{"/etc/app/dropin-shadow.conf"},
	}, &FilesSnapshot{AbsentPaths: map[string]bool{}})
	if uncheckedRes.SyncStatus != SyncOutOfSync || uncheckedRes.Matched != 0 || len(uncheckedRes.Diffs) != 1 || uncheckedRes.Diffs[0].Status != "missing" {
		t.Fatalf("expected unchecked absent_paths to fail closed as missing, got %+v", uncheckedRes)
	}

	// ValidateFiles rejects sensitive keys in ExpectedJSON and ExpectedINI.
	sensIssues := ValidateFiles(&FilesTarget{
		AuditedFiles: []AuditedFileTarget{
			{
				Path:         "/etc/app/sens.json",
				ExpectedJSON: map[string]any{"nested": map[string]any{"api_key": "x"}},
			},
			{
				Path:        "/etc/app/sens.ini",
				ExpectedINI: map[string]string{"main.password": "y"},
			},
		},
	})
	if len(sensIssues) != 2 {
		t.Fatalf("expected 2 sensitive-key validation issues, got %d: %+v", len(sensIssues), sensIssues)
	}
}
