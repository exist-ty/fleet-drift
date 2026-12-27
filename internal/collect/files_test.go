package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHashRegularFileNoFollow(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "sample.txt")
	body := []byte("hello fleet-drift files domain")
	if err := os.WriteFile(reg, body, 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	wantSum := sha256.Sum256(body)
	wantHex := hex.EncodeToString(wantSum[:])

	got, err := hashRegularFileNoFollow(reg, 1024)
	if err != nil || got != wantHex {
		t.Fatalf("hashRegularFileNoFollow = (%q, %v), want (%q, nil)", got, err, wantHex)
	}

	// Oversized file rejected.
	if _, err := hashRegularFileNoFollow(reg, int64(len(body)-1)); err == nil {
		t.Fatalf("expected oversized file to be rejected")
	}

	// Symlink rejected.
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := hashRegularFileNoFollow(link, 1024); err == nil {
		t.Fatalf("expected symlink to be rejected")
	}

	// FIFO rejected without blocking.
	fifo := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if _, err := hashRegularFileNoFollow(fifo, 1024); err == nil {
		t.Fatalf("expected FIFO to be rejected")
	}
}

func TestCollectFilesSectionsAndSecurity(t *testing.T) {
	dir := t.TempDir()
	myUID := uint32(os.Geteuid())

	// 1. Audited JSON & INI files (with embedded URL and plaintext key/value secrets that must be redacted).
	jsonPath := filepath.Join(dir, "cfg.json")
	jsonBody := `{"mode":"prod","dsn":"postgres://u:JsonSecret42@db/main","api_key":"PlainJsonKey123","nested":{"count":3,"password":"PlainNestedPass456"}}`
	if err := os.WriteFile(jsonPath, []byte(jsonBody), 0o640); err != nil {
		t.Fatalf("write json: %v", err)
	}
	jsonSum := sha256.Sum256([]byte(jsonBody))

	iniPath := filepath.Join(dir, "cfg.ini")
	iniBody := "# comment\n[main]\nworkers = 4\ndsn = postgres://u:IniSecret99@db/main\npassword = PlainIniPass789\n"
	if err := os.WriteFile(iniPath, []byte(iniBody), 0o644); err != nil {
		t.Fatalf("write ini: %v", err)
	}

	// 2. Absent paths (one missing, one regular present, one symlink present).
	absentMissing := filepath.Join(dir, "does-not-exist.conf")
	absentPresent := filepath.Join(dir, "shadow.conf")
	if err := os.WriteFile(absentPresent, []byte("x"), 0o600); err != nil {
		t.Fatalf("write shadow: %v", err)
	}
	absentLink := filepath.Join(dir, "shadow-link.conf")
	if err := os.Symlink(absentMissing, absentLink); err != nil {
		t.Fatalf("symlink absent: %v", err)
	}

	// 3. Declared binaries: valid, symlink, group-writable, non-allowlisted args, wrong UID.
	okBin := filepath.Join(dir, "okbin")
	if err := os.WriteFile(okBin, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatalf("write okbin: %v", err)
	}
	if err := os.Chmod(okBin, 0o755); err != nil {
		t.Fatalf("chmod okbin: %v", err)
	}
	okBinSum := sha256.Sum256([]byte("#!/bin/sh\necho ok\n"))

	linkBin := filepath.Join(dir, "linkbin")
	if err := os.Symlink(okBin, linkBin); err != nil {
		t.Fatalf("symlink bin: %v", err)
	}
	gwBin := filepath.Join(dir, "gwbin")
	if err := os.WriteFile(gwBin, []byte("bin"), 0o775); err != nil {
		t.Fatalf("write gwbin: %v", err)
	}
	if err := os.Chmod(gwBin, 0o775); err != nil {
		t.Fatalf("chmod gwbin: %v", err)
	}
	badArgBin := filepath.Join(dir, "badargbin")
	if err := os.WriteFile(badArgBin, []byte("bin"), 0o755); err != nil {
		t.Fatalf("write badargbin: %v", err)
	}
	if err := os.Chmod(badArgBin, 0o755); err != nil {
		t.Fatalf("chmod badargbin: %v", err)
	}

	// 4. Backup freshness: older file, newer file with .sha256 sidecar, non-matching file, symlink.
	backupDir := filepath.Join(dir, "backups")
	if err := os.Mkdir(backupDir, 0o755); err != nil {
		t.Fatalf("mkdir backups: %v", err)
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	oldFile := filepath.Join(backupDir, "db-old.tar.zst")
	newFile := filepath.Join(backupDir, "db-new.tar.zst")
	sidecar := newFile + ".sha256"
	otherFile := filepath.Join(backupDir, "README.txt")
	if err := os.WriteFile(oldFile, []byte("old"), 0o600); err != nil {
		t.Fatalf("write oldFile: %v", err)
	}
	if err := os.WriteFile(newFile, []byte("new"), 0o600); err != nil {
		t.Fatalf("write newFile: %v", err)
	}
	if err := os.WriteFile(sidecar, []byte("deadbeef  db-new.tar.zst\n"), 0o600); err != nil {
		t.Fatalf("write sidecar: %v", err)
	}
	if err := os.WriteFile(otherFile, []byte("ignore"), 0o600); err != nil {
		t.Fatalf("write otherFile: %v", err)
	}
	if err := os.Chtimes(oldFile, now.Add(-48*time.Hour), now.Add(-48*time.Hour)); err != nil {
		t.Fatalf("chtimes old: %v", err)
	}
	if err := os.Chtimes(newFile, now.Add(-2*time.Hour), now.Add(-2*time.Hour)); err != nil {
		t.Fatalf("chtimes new: %v", err)
	}
	if err := os.Chtimes(otherFile, now.Add(-1*time.Minute), now.Add(-1*time.Minute)); err != nil {
		t.Fatalf("chtimes other: %v", err)
	}

	missingBackupDir := filepath.Join(dir, "missing-backups")
	symlinkBackupDir := filepath.Join(dir, "symlink-backups")
	if err := os.Symlink(backupDir, symlinkBackupDir); err != nil {
		t.Fatalf("symlink backupDir: %v", err)
	}

	fx := &fakeExec{
		outputs: map[string]string{
			okBin + " --version": "okbin 3.1.4 token=BinSecret77\n",
		},
	}
	prof := &Profile{
		Files: &FilesProfile{
			AuditedFiles: []AuditedFileProfile{
				{Path: jsonPath, Hash: true, ParseJSON: true},
				{Path: iniPath, ParseINI: true},
			},
			AbsentPaths: []string{absentMissing, absentPresent, absentLink},
			DeclaredBinaries: []DeclaredBinaryProfile{
				{Path: okBin, Hash: true, VersionArgs: []string{"--version"}},
				{Path: linkBin, VersionArgs: []string{"--version"}},
				{Path: gwBin, VersionArgs: []string{"--version"}},
				{Path: badArgBin, VersionArgs: []string{"-c"}},
			},
			BackupFreshness: []BackupFreshnessProfile{
				{Name: "pg", Dir: backupDir, Glob: "*.tar.zst", RequireSHA256Sidecar: true},
				{Name: "missing_dir", Dir: missingBackupDir, Glob: "*.tar.zst"},
				{Name: "symlink_dir", Dir: symlinkBackupDir, Glob: "*.tar.zst"},
			},
		},
	}

	snap, err := collectFilesWithUID(context.Background(), fx, prof, func() time.Time { return now }, myUID)
	if err != nil {
		t.Fatalf("collectFilesWithUID: %v", err)
	}

	// Ensure no secrets leak anywhere in serialized snapshot JSON.
	rawSnap, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snap: %v", err)
	}
	for _, secret := range []string{"JsonSecret42", "PlainJsonKey123", "PlainNestedPass456", "IniSecret99", "PlainIniPass789", "BinSecret77"} {
		if strings.Contains(string(rawSnap), secret) {
			t.Fatalf("snapshot leaked secret %q: %s", secret, rawSnap)
		}
	}

	// Verify audited files.
	jAct := snap.AuditedFiles[jsonPath]
	if !jAct.Exists || jAct.Type != "regular file" || jAct.SHA256 != hex.EncodeToString(jsonSum[:]) || jAct.ParsedJSON["mode"] != "prod" || jAct.Error != "" {
		t.Fatalf("unexpected json audited file: %+v", jAct)
	}
	iAct := snap.AuditedFiles[iniPath]
	if !iAct.Exists || iAct.ParsedINI["main.workers"] != "4" || iAct.Error != "" {
		t.Fatalf("unexpected ini audited file: %+v", iAct)
	}

	// Verify absent paths.
	if snap.AbsentPaths[absentMissing] || !snap.AbsentPaths[absentPresent] || !snap.AbsentPaths[absentLink] {
		t.Fatalf("unexpected absent_paths: %+v", snap.AbsentPaths)
	}

	// Verify declared binaries.
	bAct := snap.DeclaredBinaries[okBin]
	if !bAct.Exists || !bAct.Executable || bAct.SHA256 != hex.EncodeToString(okBinSum[:]) || !strings.Contains(bAct.VersionOutput, "okbin 3.1.4") || bAct.Error != "" {
		t.Fatalf("unexpected okbin actual: %+v", bAct)
	}
	for _, rejected := range []string{linkBin, gwBin, badArgBin} {
		if snap.DeclaredBinaries[rejected].Error == "" {
			t.Errorf("expected error for unsafe/disallowed binary %s, got %+v", rejected, snap.DeclaredBinaries[rejected])
		}
	}

	// Wrong UID rejected for version execution.
	wrongUIDSnap, err := collectFilesWithUID(context.Background(), fx, &Profile{
		Files: &FilesProfile{DeclaredBinaries: []DeclaredBinaryProfile{{Path: okBin, VersionArgs: []string{"--version"}}}},
	}, func() time.Time { return now }, myUID+1)
	if err != nil {
		t.Fatalf("wrongUID collectFilesWithUID: %v", err)
	}
	if wrongUIDSnap.DeclaredBinaries[okBin].Error == "" {
		t.Fatalf("expected wrong UID binary version probe to be rejected")
	}

	// Verify backup freshness.
	pgBackup := snap.BackupFreshness["pg"]
	if !pgBackup.Found || pgBackup.NewestFile != newFile || !pgBackup.HasSHA256Sidecar || pgBackup.AgeHours != 2.0 || pgBackup.Error != "" {
		t.Fatalf("unexpected pg backup freshness: %+v", pgBackup)
	}
	missBackup := snap.BackupFreshness["missing_dir"]
	if missBackup.Found || missBackup.Error == "" {
		t.Fatalf("expected missing_dir error recorded cleanly, got %+v", missBackup)
	}
	symBackup := snap.BackupFreshness["symlink_dir"]
	if symBackup.Found || !strings.Contains(symBackup.Error, "symlink") {
		t.Fatalf("expected symlink_dir rejected cleanly, got %+v", symBackup)
	}
}

func TestProfileGuardFilesValidation(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	myUID := uint32(os.Geteuid())

	valid := `files:
  audited_files:
    - path: /etc/app/settings.json
      hash: true
      parse_json: true
  absent_paths:
    - /etc/app/shadow.conf
  declared_binaries:
    - path: /usr/local/bin/tool
      hash: true
      version_args: ["--version"]
  backup_freshness:
    - name: nightly
      dir: /var/backups/app
      glob: "*.tar.zst"
      require_sha256_sidecar: true
`
	validPath := filepath.Join(baseDir, "files-ok.yml")
	if err := os.WriteFile(validPath, []byte(valid), 0o644); err != nil {
		t.Fatalf("write valid profile: %v", err)
	}
	if _, err := loadProfileWithPolicy(validPath, baseDir, myUID); err != nil {
		t.Fatalf("expected valid files profile to load, got: %v", err)
	}

	badProfiles := map[string]string{
		"bad_audited_rel.yml":  "files:\n  audited_files:\n    - path: rel/file\n",
		"bad_absent_dot.yml":   "files:\n  absent_paths:\n    - /etc/../bad\n",
		"bad_bin_args.yml":     "files:\n  declared_binaries:\n    - path: /usr/bin/x\n      version_args: [\"-c\"]\n",
		"bad_backup_glob.yml":  "files:\n  backup_freshness:\n    - name: b\n      dir: /var/b\n      glob: \"sub/*.tar\"\n",
		"bad_backup_name.yml":  "files:\n  backup_freshness:\n    - name: \"\"\n      dir: /var/b\n      glob: \"*.tar\"\n",
		"dup_audited_path.yml": "files:\n  audited_files:\n    - path: /etc/a\n    - path: /etc/a\n",
	}
	for name, body := range badProfiles {
		p := filepath.Join(baseDir, name)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := loadProfileWithPolicy(p, baseDir, myUID); err == nil {
			t.Errorf("expected profile guard to reject %s", name)
		}
	}
}
