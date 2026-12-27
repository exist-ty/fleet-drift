package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISubcommandsAndExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, &out, &errBuf); code != exitOK {
		t.Fatalf("version exit = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "fleet-drift") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	if code := run([]string{"bogus"}, &out, &errBuf); code != exitError {
		t.Fatalf("bogus exit = %d, want 1", code)
	}
	if code := run([]string{"check", "--inventory", "a.yml"}, &out, &errBuf); code != exitError {
		t.Fatalf("check missing snapshot/ssh exit = %d, want 1", code)
	}
	if code := run([]string{"validate", "--inventory", "a.yml", "--format", "xml"}, &out, &errBuf); code != exitError {
		t.Fatalf("validate invalid format exit = %d, want 1", code)
	}
	if code := run([]string{"collect", "--timeout", "0s"}, &out, &errBuf); code != exitError {
		t.Fatalf("collect zero timeout exit = %d, want 1", code)
	}
	if code := run([]string{"check", "--inventory", "a.yml", "--snapshot", "s.json", "--timeout", "-1s"}, &out, &errBuf); code != exitError {
		t.Fatalf("check negative timeout exit = %d, want 1", code)
	}

	dir := t.TempDir()
	validInv := filepath.Join(dir, "ok.yml")
	if err := os.WriteFile(validInv, []byte("declared_packages:\n  - name: pgbouncer\n    version: \"1.26.2\"\n"), 0o600); err != nil {
		t.Fatalf("write inv: %v", err)
	}
	badPinInv := filepath.Join(dir, "badpin.yml")
	if err := os.WriteFile(badPinInv, []byte("apt_pins:\n  - name: bad\n    stanzas:\n      - package: \"*\"\n        pin: \"origin apt.postgresql.org\"\n        pin_priority: 900\n"), 0o600); err != nil {
		t.Fatalf("write badpin inv: %v", err)
	}
	cleanSnap := filepath.Join(dir, "clean.json")
	if err := os.WriteFile(cleanSnap, []byte(`{"schema_version":1,"collected_at":"2026-12-27T00:00:00Z","domains":["pkg"],"pkg":{"packages":[{"name":"pgbouncer","version":"1.26.2","status":"install ok installed"}]}}`), 0o600); err != nil {
		t.Fatalf("write clean snap: %v", err)
	}
	driftedSnap := filepath.Join(dir, "drifted.json")
	if err := os.WriteFile(driftedSnap, []byte(`{"schema_version":1,"collected_at":"2026-12-27T00:00:00Z","domains":["pkg"],"pkg":{"packages":[{"name":"pgbouncer","version":"1.25.0","status":"install ok installed"}]}}`), 0o600); err != nil {
		t.Fatalf("write drifted snap: %v", err)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "--inventory", validInv}, &out, &errBuf); code != exitOK {
		t.Fatalf("validate ok exit = %d, stderr=%s", code, errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "--inventory", badPinInv}, &out, &errBuf); code != exitDrift {
		t.Fatalf("validate badpin exit = %d, want 2", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--inventory", validInv, "--domain", "pkg", "--snapshot", cleanSnap}, &out, &errBuf); code != exitOK {
		t.Fatalf("check clean exit = %d, stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--inventory", validInv, "--domain", "pkg", "--snapshot", driftedSnap, "--format", "json"}, &out, &errBuf); code != exitDrift {
		t.Fatalf("check drifted exit = %d, want 2", code)
	}
	if !strings.Contains(out.String(), `"total_diffs": 1`) {
		t.Fatalf("expected JSON report with total_diffs=1, got %s", out.String())
	}

	// Single-host --format prom and invalid --profile / --format rejection.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--inventory", validInv, "--domain", "pkg", "--snapshot", cleanSnap, "--format", "prom"}, &out, &errBuf); code != exitOK {
		t.Fatalf("check prom exit = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `fleet_drift_sync_status{host="ok",domain="pkg"} 1`) {
		t.Fatalf("unexpected prom output: %s", out.String())
	}
	if code := run([]string{"check", "--inventory", validInv, "--snapshot", cleanSnap, "--format", "yaml"}, &out, &errBuf); code != exitError {
		t.Fatalf("invalid format exit = %d, want 1", code)
	}
	if code := run([]string{"check", "--inventory", validInv, "--ssh", "db-01", "--profile", "/tmp/bad.yml"}, &out, &errBuf); code != exitError {
		t.Fatalf("unsafe profile exit = %d, want 1", code)
	}
	if code := run([]string{"check", "--fleet", "f.yml", "--inventory", validInv}, &out, &errBuf); code != exitError {
		t.Fatalf("fleet + inventory exit = %d, want 1", code)
	}

	// Fleet check: clean (exit 0), drift (exit 2), host error (exit 1).
	fleetClean := filepath.Join(dir, "fleet-clean.yml")
	if err := os.WriteFile(fleetClean, []byte("hosts:\n  - name: db-01\n    inventory: ok.yml\n    snapshot: clean.json\n    domains: [pkg]\n"), 0o600); err != nil {
		t.Fatalf("write fleet clean: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--fleet", fleetClean, "--format", "prom", "--concurrency", "2"}, &out, &errBuf); code != exitOK {
		t.Fatalf("fleet clean exit = %d, stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `fleet_drift_host_error{host="db-01"} 0`) {
		t.Fatalf("unexpected fleet prom output: %s", out.String())
	}

	fleetDrift := filepath.Join(dir, "fleet-drift.yml")
	if err := os.WriteFile(fleetDrift, []byte("hosts:\n  - name: db-01\n    inventory: ok.yml\n    snapshot: clean.json\n    domains: [pkg]\n  - name: prod-01\n    inventory: ok.yml\n    snapshot: drifted.json\n    domains: [pkg]\n"), 0o600); err != nil {
		t.Fatalf("write fleet drift: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--fleet", fleetDrift, "--format", "json"}, &out, &errBuf); code != exitDrift {
		t.Fatalf("fleet drift exit = %d, want 2 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"out_of_sync_hosts": 1`) {
		t.Fatalf("unexpected fleet drift json: %s", out.String())
	}

	fleetErr := filepath.Join(dir, "fleet-err.yml")
	if err := os.WriteFile(fleetErr, []byte("hosts:\n  - name: db-01\n    inventory: ok.yml\n    snapshot: clean.json\n    domains: [pkg]\n  - name: dev-01\n    inventory: ok.yml\n    snapshot: missing.json\n    domains: [pkg]\n"), 0o600); err != nil {
		t.Fatalf("write fleet err: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--fleet", fleetErr, "--format", "text"}, &out, &errBuf); code != exitError {
		t.Fatalf("fleet err exit = %d, want 1 (stdout=%s stderr=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), "errors=1") || !strings.Contains(out.String(), "synced=1") {
		t.Fatalf("expected sibling host to finish despite error, got: %s", out.String())
	}

	// --fleet-timeout validation and usage with --fleet.
	if code := run([]string{"check", "--inventory", validInv, "--snapshot", cleanSnap, "--fleet-timeout", "2m"}, &out, &errBuf); code != exitError {
		t.Fatalf("--fleet-timeout without --fleet exit = %d, want 1", code)
	}
	if code := run([]string{"check", "--fleet", fleetClean, "--fleet-timeout", "0s"}, &out, &errBuf); code != exitError {
		t.Fatalf("invalid --fleet-timeout exit = %d, want 1", code)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--fleet", fleetClean, "--fleet-timeout", "2m", "--timeout", "30s"}, &out, &errBuf); code != exitOK {
		t.Fatalf("fleet with --fleet-timeout exit = %d, stderr=%s", code, errBuf.String())
	}

	// Wave 2C: --server-configs forbidden key exits 2 without leaking secret value; apply_live exits 1.
	scForbidden := filepath.Join(dir, "sc-forbidden.yml")
	if err := os.WriteFile(scForbidden, []byte("server_configs:\n  redis:\n    conf_path: /etc/redis/app.conf\n    manage_mode: audit_only\n    requirepass: \"ULTRA_SECRET_VALUE\"\n"), 0o600); err != nil {
		t.Fatalf("write sc-forbidden: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "--server-configs", scForbidden}, &out, &errBuf); code != exitDrift {
		t.Fatalf("validate forbidden server_configs exit = %d, want 2 (stderr=%s)", code, errBuf.String())
	}
	if strings.Contains(errBuf.String(), "ULTRA_SECRET_VALUE") || strings.Contains(out.String(), "ULTRA_SECRET_VALUE") {
		t.Fatalf("secret value leaked in CLI output")
	}

	scApply := filepath.Join(dir, "sc-apply.yml")
	if err := os.WriteFile(scApply, []byte("server_configs_apply_live: true\nserver_configs: {}\n"), 0o600); err != nil {
		t.Fatalf("write sc-apply: %v", err)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"validate", "--server-configs", scApply}, &out, &errBuf); code != exitError {
		t.Fatalf("validate server_configs_apply_live=true exit = %d, want 1", code)
	}
}
