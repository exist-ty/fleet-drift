package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadWaveBFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "host.yml")
	content := `
systemd_slices:
  - name: apps.slice
    cpu_weight: 400
    memory_low: 0
systemd_units:
  - name: prune.timer
    load_state: loaded
    unit_file_state: enabled
    on_failure: ops-unit-failed@prune.service
    nice: 15
    state_directory: prune
    environment:
      LOG_LEVEL: info
    on_calendar: "*-*-* 03:40:00"
    persistent: true
    randomized_delay_sec: 15min
    on_boot_sec: 5min
    on_unit_active_sec: 1h
manual_packages:
  - curl
  - nginx
kernel_waiver:
  current_running: 6.12.1-amd64
  target_version: 6.12.9-amd64
  expires: "2026-12-31"
max_pending_security_updates: 3
docker:
  containers:
    - name: api
      image_prefix: "ghcr.io/example/api:"
      min_memory_bytes: 268435456
      healthcheck_substring: "/healthz"
  sandbox_invariants:
    require_memory_limit_on_running: true
    uncapped_running_allowlist:
      - /allowed-helper
    expected_exited_rollback_containers:
      - /api-rollback
    exited_rollback_retain_until: "2026-12-31"
expected_containers:
  worker:
    expected_healthcheck_substring: "pg_isready"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write host.yml: %v", err)
	}
	inv, err := Load(LoadOptions{HostVarsPath: path})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Systemd == nil || len(inv.Systemd.Slices) != 1 || inv.Systemd.Slices[0].MemoryLow != "0" {
		t.Fatalf("unexpected systemd slices: %+v", inv.Systemd)
	}
	u := inv.Systemd.Units[0]
	if u.LoadState != "loaded" || u.UnitFileState != "enabled" || u.Nice == nil || *u.Nice != 15 ||
		u.StateDirectory != "prune" || u.Environment["LOG_LEVEL"] != "info" ||
		u.OnCalendar != "*-*-* 03:40:00" || u.Persistent == nil || !*u.Persistent ||
		u.RandomizedDelaySec != "15min" || u.OnBootSec != "5min" || u.OnUnitActiveSec != "1h" {
		t.Fatalf("unexpected systemd unit fields: %+v", u)
	}
	if inv.Pkg == nil || len(inv.Pkg.ManualPackages) != 2 || inv.Pkg.KernelWaiver == nil ||
		inv.Pkg.KernelWaiver.TargetVersion != "6.12.9-amd64" ||
		inv.Pkg.MaxPendingSecurityUpdates == nil || *inv.Pkg.MaxPendingSecurityUpdates != 3 {
		t.Fatalf("unexpected pkg wave B fields: %+v", inv.Pkg)
	}
	if inv.Docker == nil || inv.Docker.SandboxInvariants == nil ||
		!inv.Docker.SandboxInvariants.RequireMemoryLimitOnRunning ||
		len(inv.Docker.SandboxInvariants.UncappedRunningAllowlist) != 1 ||
		inv.Docker.SandboxInvariants.UncappedRunningAllowlist[0] != "allowed-helper" ||
		inv.Docker.SandboxInvariants.ExpectedExitedRollbackContainers[0] != "api-rollback" {
		t.Fatalf("unexpected docker sandbox invariants: %+v", inv.Docker)
	}
	if len(inv.Docker.Containers) != 2 {
		t.Fatalf("expected 2 docker containers, got %d", len(inv.Docker.Containers))
	}
	if inv.Docker.Containers[0].Name != "api" || inv.Docker.Containers[0].HealthcheckSubstring != "/healthz" ||
		inv.Docker.Containers[0].ImagePrefix != "ghcr.io/example/api:" || inv.Docker.Containers[0].MinMemoryBytes != 268435456 {
		t.Fatalf("unexpected api container target: %+v", inv.Docker.Containers[0])
	}
	if inv.Docker.Containers[1].Name != "worker" || inv.Docker.Containers[1].HealthcheckSubstring != "pg_isready" || !inv.Docker.Containers[1].RequireHealthcheck {
		t.Fatalf("unexpected worker container target: %+v", inv.Docker.Containers[1])
	}
}
