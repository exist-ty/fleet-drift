package transport

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

func TestSSHRunnerRejectsInjection(t *testing.T) {
	badTargets := []string{
		"",
		"db-01; rm -rf /",
		"db-01 && whoami",
		"$(id)",
		"`id`",
		"-oProxyCommand=id",
		"user@host\nwhoami",
		"host with space",
		"host|cat /etc/passwd",
		"@missinguser",
		"user@",
	}
	for _, target := range badTargets {
		r := &SSHRunner{Target: target}
		if _, err := r.BuildArgs([]domain.Domain{domain.DomainPkg}); err == nil {
			t.Errorf("expected SSHRunner to reject target %q", target)
		}
	}

	badBins := []string{
		"relative/bin",
		"/usr/local/sbin/../bin/fleet-drift",
		"/usr/local//sbin/fleet-drift",
		"/usr/local/sbin/fleet-drift;id",
		"/usr/local/sbin/fleet drift",
	}
	for _, bin := range badBins {
		r := &SSHRunner{Target: "db-01", CollectorBin: bin}
		if _, err := r.BuildArgs([]domain.Domain{domain.DomainPkg}); err == nil {
			t.Errorf("expected SSHRunner to reject collector bin %q", bin)
		}
	}

	badProfiles := []string{
		"/etc/other/db-01.yml",
		"/etc/fleet-drift/../passwd.yml",
		"/etc/fleet-drift//db-01.yml",
		"/etc/fleet-drift/db-01.txt",
		"/etc/fleet-drift/db-01.yml;id",
		"relative.yml",
	}
	for _, prof := range badProfiles {
		r := &SSHRunner{Target: "db-01", ProfilePath: prof}
		if _, err := r.BuildArgs([]domain.Domain{domain.DomainPkg}); err == nil {
			t.Errorf("expected SSHRunner to reject profile path %q", prof)
		}
	}

	r := &SSHRunner{Target: "ci-drift@db-01", ProfilePath: "/etc/fleet-drift/hosts/db-01.yaml"}
	args, err := r.BuildArgs([]domain.Domain{domain.DomainSystemd, domain.DomainPkg})
	if err != nil {
		t.Fatalf("unexpected error for valid target: %v", err)
	}
	want := []string{
		"-T",
		"-n",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=10",
		"-o", "ServerAliveCountMax=3",
		"-o", "ClearAllForwardings=yes",
		"--",
		"ci-drift@db-01",
		"sudo", "-n", DefaultCollectorBin, "collect", "--domain", "systemd,pkg", "--profile", "/etc/fleet-drift/hosts/db-01.yaml",
	}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("BuildArgs = %v, want %v", args, want)
	}

	// N-6: duplicate domains must be deduplicated BEFORE checking len == len(AllDomains()).
	dupArgs, err := (&SSHRunner{Target: "ci-drift@db-01"}).BuildArgs([]domain.Domain{
		domain.DomainPkg, domain.DomainPkg, domain.DomainPkg, domain.DomainPkg,
	})
	if err != nil {
		t.Fatalf("unexpected error for duplicate domains: %v", err)
	}
	if got := dupArgs[len(dupArgs)-1]; got != "pkg" {
		t.Fatalf("duplicate domains escalated to %q, want \"pkg\"", got)
	}

	allArgs, err := (&SSHRunner{Target: "ci-drift@db-01"}).BuildArgs(domain.AllDomains())
	if err != nil {
		t.Fatalf("unexpected error for all domains: %v", err)
	}
	if got := allArgs[len(allArgs)-1]; got != "all" {
		t.Fatalf("all domains formatted as %q, want \"all\"", got)
	}
}

func TestFileRunnerRejectsUnknownFieldsAndBadSchema(t *testing.T) {
	dir := t.TempDir()

	validFile := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validFile, []byte(`{"schema_version":1,"collected_at":"2026-12-27T00:00:00Z","domains":["pkg"]}`), 0o600); err != nil {
		t.Fatalf("write valid snapshot: %v", err)
	}
	snap, err := (&FileRunner{Path: validFile}).Collect(context.Background(), nil)
	if err != nil || snap.SchemaVersion != 1 {
		t.Fatalf("expected valid snapshot decode, got snap=%+v err=%v", snap, err)
	}

	unknownField := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownField, []byte(`{"schema_version":1,"collected_at":"2026-12-27T00:00:00Z","domains":["pkg"],"env":["SECRET=1"]}`), 0o600); err != nil {
		t.Fatalf("write unknown snapshot: %v", err)
	}
	if _, err := (&FileRunner{Path: unknownField}).Collect(context.Background(), nil); err == nil {
		t.Errorf("expected DisallowUnknownFields to reject unknown 'env' field")
	}

	badSchema := filepath.Join(dir, "schema99.json")
	if err := os.WriteFile(badSchema, []byte(`{"schema_version":99,"collected_at":"2026-12-27T00:00:00Z","domains":["pkg"]}`), 0o600); err != nil {
		t.Fatalf("write bad schema snapshot: %v", err)
	}
	if _, err := (&FileRunner{Path: badSchema}).Collect(context.Background(), nil); err == nil {
		t.Errorf("expected unsupported schema_version 99 to fail")
	}

	trailing := filepath.Join(dir, "trailing.json")
	if err := os.WriteFile(trailing, []byte(`{"schema_version":1,"collected_at":"2026-12-27T00:00:00Z","domains":["pkg"]}{}`), 0o600); err != nil {
		t.Fatalf("write trailing snapshot: %v", err)
	}
	if _, err := (&FileRunner{Path: trailing}).Collect(context.Background(), nil); err == nil {
		t.Errorf("expected trailing JSON data to fail")
	}
}
