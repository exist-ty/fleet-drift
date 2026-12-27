<div align="center">

# fleet-drift

**Single-binary, strictly read-only GitOps drift collector and multi-host checker for bare-metal Linux.**

[![CI](https://github.com/exist-ty/fleet-drift/actions/workflows/ci.yml/badge.svg)](https://github.com/exist-ty/fleet-drift/actions/workflows/ci.yml)
[![CodeQL](https://github.com/exist-ty/fleet-drift/actions/workflows/codeql.yml/badge.svg)](https://github.com/exist-ty/fleet-drift/actions/workflows/codeql.yml)
[![Go 1.27](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)](go.mod)
[![Release v0.4.0](https://img.shields.io/badge/release-v0.4.0-2563EB)](https://github.com/exist-ty/fleet-drift/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-16A34A)](LICENSE)
[![Static CGO_ENABLED=0](https://img.shields.io/badge/binary-CGO__ENABLED%3D0%20static-475569)](#quick-start)

</div>

One CGO-free static Go binary acts as both the root-owned read-only host collector (`fleet-drift collect`) and the multi-host CI/CLI drift checker (`fleet-drift check`) across Linux servers — zero daemon, zero database, zero shell execution, zero container secret reads.

| Measured Metric | Value |
|---|---|
| Static binary size (`linux/amd64`, `-trimpath -ldflags "-s -w"`) | `5.0M` (`5,218,464 bytes`) |
| Direct dependencies (`go.mod`) | **2** (`golang.org/x/sync`, `gopkg.in/yaml.v3`) |
| Inspection domains | **10** (bounded concurrency up to 10/host) |
| Test suite (`go test -v -count=1 ./...`) | **172 passed** (82 top-level, 90 subtests), **0 failed**, **0 skipped** (6 packages) |
| SSH overhead (`--fleet`) | **1 connection/host** (default concurrency `4`, max `32`, `--fleet-timeout` default `5m`) |
| Snapshot schema | Strict JSON **v1** (`DisallowUnknownFields()`, per-domain `DomainErrors` isolation) |

---

## Architecture

```text
                         ┌────────────────────────┐
                         │    Declarative YAML    │
                         │  inventory / topology  │
                         │   docker / fleet.yml   │
                         └───────────┬────────────┘
                                     │ validate / load
                                     ▼
┌──────────────┐   SSH/JSON v1  ┌────────────────────────┐
│   Host(s)    │◄──────────────►│    fleet-drift CLI     │
│   collect    │  (1 conn/host) │  validate | check |    │
│  (read-only, │                │  check --fleet         │
│  fixed argv) │                └───────────┬────────────┘
└──────────────┘                            │
                                            ├── text  (human summary)
                                            ├── json  (schema v1 report)
                                            └── prom  (node_exporter textfile)
```

Dependencies point strictly inward toward `internal/domain` (enforced by `TestDomainPackagePurity` via `go/parser`). See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the Design It Twice record and full JSON v1 schema.

### Comparison with Argo CD

| Aspect | Argo CD | `fleet-drift` |
|---|---|---|
| Target runtime | Kubernetes clusters | Bare-metal / VM Linux hosts (`systemd`, `apt`, `nftables`, Docker, databases, proxies) |
| Footprint | Multi-component control plane + Redis + UI | Single `5.0M` static Go binary; no daemon, cache, or DB |
| Status model | `SyncStatus` + `HealthStatus` | Same two-axis model (`Synced`/`OutOfSync`/`Unknown` + `Healthy`/`Degraded`/`Unknown`) |
| Resource identity | GVK + namespace + name | Canonical `ResourceKey` (`domain/kind/name`) |
| Exceptions | Sync ignores | Dated `drift_ignores:` with required `reason` + UTC `YYYY-MM-DD` `expires` |
| Mutation policy | Automated sync / prune | Strictly read-only audit; manual GitOps apply |

---

## Domain Matrix

All 10 domains execute concurrently with bounded limits using strictly read-only, fixed-argv collectors (zero `sh -c`). Failures are isolated per domain in `Snapshot.DomainErrors` so healthy sibling domains finish and failing domains report `SyncUnknown`/`HealthDegraded`:

| Domain | What It Checks | Read-Only Collectors Used |
|---|---|---|
| `host_topology` | TCP listeners (`loopback`/`lan`/`public`/`wildcard`, `%iface` zone stripping), `nftables` base chain & ordered rule baseline (`policy == "drop"`), `/etc/fstab`, live mounts, swap devices (+ `/dev/mapper` symlinks), Docker volumes & lifecycle | `/usr/bin/ss -tlnp`, `/usr/sbin/nft list table <family> <name>`, `/etc/fstab`, `/usr/bin/findmnt`, `/usr/sbin/swapon --show --bytes`, `/dev/mapper` `EvalSymlinks`, `/usr/bin/docker volume ls` |
| `systemd` | Slices (`MemoryLow`/`MemoryHigh`/`MemoryMax`), units (`LoadState`, `UnitFileState`, `OnFailure`, `Nice`, `StateDirectory`, non-sensitive `Environment`), timers (`OnCalendar`, `Persistent`, `RandomizedDelayUSec`, `OnBootSec`, `OnUnitActiveSec`), security hardening profiles, failed units | `/usr/bin/systemctl --failed`, `/usr/bin/systemctl show` (fixed property allowlist; `Environment` redacted before storage) |
| `pkg` | `dpkg` versions (list or `map[name]version` `declared_packages`), DEB822 `.sources` repos, `/etc/apt/preferences.d/*` strict pin policy (incl. duplicate-key & `Pin: version 19.*` guards), `manual_packages` exact set diff, `kernel_waiver` expiry, `max_pending_security_updates` budget | `/usr/bin/dpkg-query -W`, `/usr/bin/apt-get -s -o Debug::NoLocking=1 upgrade`, `/usr/bin/apt-mark showmanual`, `/usr/bin/uname -r`, direct read of APT `.sources` / `preferences.d` |
| `docker` | Non-secret container metadata (image, `image_prefix`, `@sha256:` digest pin, state/status, healthcheck presence & redacted `healthcheck_substring`, restart policy, memory/`min_memory_bytes`/swap, CPUs, `pids_limit`, `cgroup_parent`, `oom_score_adj`, `stop_timeout_seconds`) plus `sandbox_invariants` (running memory-limit enforcement, allowlist, exited rollback containers & `retain_until`); supports `docker:`, `container_caps:`, and `expected_containers:` | `/usr/bin/docker ps -a`, `/usr/bin/docker inspect` (hardcoded Docker-29-safe template; zero `.Config.Env`, `.Mounts`, or `.HostConfig.Binds`; `healthcheck_test` redacted) |
| `postgres` | Clusters (PG 16–20), drop-in settings (PG bool/unit normalization), HBA rules, role configs & grants, `postgresql.auto.conf` override detection, read-only `psql` checks | `/usr/bin/systemctl is-active` (via `StatusExecutor`), `/usr/sbin/runuser` + `/usr/bin/psql` (read-only fixed SQL), direct read of cluster config files |
| `pgbouncer` | `[databases]` / `[pgbouncer]` / `pgbouncer_hba.conf`, FD budget checks, stat-only TLS private keys, `userlist.txt` streamed in memory (`O_NONBLOCK`) to compute line count, role names, and SHA-256 digest without storing, returning, or logging credentials | `/usr/bin/ls`, `/usr/bin/stat`, direct read of non-secret `.ini`/`hba` configs |
| `nginx` | Safe paths & forbidden artifacts (`.htpasswd`, `.key`, `.pem`, `.crt`, `.p12`, `.pfx`, `.bak`), pure-RE2 inline secret scanner, managed-file in-process streaming SHA-256 (`O_NOFOLLOW\|O_NONBLOCK`) vs stat-only `external_secret_files`, syntax gate | `/usr/bin/ls`, `/usr/bin/stat`, in-process `O_NOFOLLOW` SHA-256, `/usr/sbin/nginx -t` (via `StatusExecutor`) |
| `server_configs` | Redis (audit-only + redacted ACL), pgBackRest INI, Prometheus hub YAML + stat-only secrets + `/etc/default/*`, Vector JSON, sysctl (file + live), logrotate, UFW baseline rules, Airflow non-secret env + read-only `slot_pool` counts; rejects forbidden secret keys and `apply_live`/`reload_services: true` | `/usr/bin/ls`, `/usr/bin/stat`, `/usr/sbin/sysctl -n`, `/usr/sbin/ufw status numbered`, `/usr/sbin/runuser` + `/usr/bin/psql` (read-only pool counts) |
| `caddy` | Managed Caddyfile/fragment owner/group/mode + in-process streaming SHA-256 (`O_NOFOLLOW\|O_NONBLOCK`), rejecting `.key`, `.pem`, `.p12`, `.pfx`, `.bak`, `backup-`, `tls/`, config validation gate, optional public TLS cert expiry | `/usr/bin/stat`, in-process `O_NOFOLLOW` SHA-256, `/usr/bin/caddy validate --config`, `/usr/bin/openssl x509 -noout -enddate` |
| `files` | `audited_files` (presence/type/owner/group/mode/SHA-256/canonical JSON/INI without dumping raw contents), `absent_paths`, `declared_binaries` (regular/exec/owner/mode + strict version-args allowlist), `backup_freshness` (newest matching file age + optional `.sha256` sidecar) | Direct `O_NOFOLLOW\|O_NONBLOCK` stat/streaming SHA-256/parse, fixed allowlisted `--version` checks |

---

## Quick Start

### 1. Install

**Option A — Download a static release binary (with SHA-256 verification)**

```bash
VERSION=v0.4.0
ARCH=amd64 # or arm64
curl -fsSLO "https://github.com/exist-ty/fleet-drift/releases/download/${VERSION}/fleet-drift-linux-${ARCH}"
curl -fsSLO "https://github.com/exist-ty/fleet-drift/releases/download/${VERSION}/SHA256SUMS.txt"
grep "fleet-drift-linux-${ARCH}$" SHA256SUMS.txt | sha256sum -c -
install -m 0755 "fleet-drift-linux-${ARCH}" /usr/local/bin/fleet-drift
fleet-drift version
```

**Option B — `go install` (Go 1.27+)**

```bash
go install github.com/exist-ty/fleet-drift/cmd/fleet-drift@v0.4.0
```

**Option C — Build from source**

```bash
git clone https://github.com/exist-ty/fleet-drift.git
cd fleet-drift
CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=$(git describe --tags --always) -X main.commit=$(git rev-parse --short HEAD) -X main.date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o fleet-drift ./cmd/fleet-drift
./fleet-drift version
```

### 2. Validate example manifests offline

Ready-to-use synthetic manifests live in [`examples/`](examples/):

```bash
fleet-drift validate \
  --inventory examples/inventory.yml \
  --host-topology examples/host-topology.yml \
  --format json
```

### 3. Collect a snapshot on a managed host

```bash
# Install binary and root-owned collector profile on the target host
install -o root -g root -m 0750 fleet-drift /usr/local/sbin/fleet-drift
install -o root -g root -m 0750 -d /etc/fleet-drift
install -o root -g root -m 0640 examples/profile.yml /etc/fleet-drift/app-01.yml

# Collect read-only JSON v1 snapshot
/usr/local/sbin/fleet-drift collect --domain all --profile /etc/fleet-drift/app-01.yml > app-01.json
```

### 4. Check one host (offline snapshot or read-only SSH)

```bash
# Offline against a captured snapshot
fleet-drift check \
  --inventory examples/inventory.yml \
  --host-topology examples/host-topology.yml \
  --snapshot app-01.json

# Live over read-only SSH (single connection, strict host key checking)
fleet-drift check \
  --inventory examples/inventory.yml \
  --host-topology examples/host-topology.yml \
  --ssh ci-drift@app-01.example.internal \
  --profile /etc/fleet-drift/app-01.yml
```

### 5. Check a fleet concurrently (`--fleet`)

Relative paths inside `fleet.yml` resolve relative to the directory containing `fleet.yml`:

```bash
fleet-drift check --fleet examples/fleet.yml --concurrency 4 --fleet-timeout 5m --format text
fleet-drift check --fleet examples/fleet.yml --timeout 90s --format json
```

### 6. Export Prometheus textfile metrics (`--format prom`)

```bash
tmp="/var/lib/node_exporter/textfile_collector/fleet_drift.prom.$$"
trap 'rm -f "$tmp"' EXIT
fleet-drift check --fleet examples/fleet.yml --format prom > "$tmp"
rc=$?
if [ -s "$tmp" ]; then
  mv "$tmp" /var/lib/node_exporter/textfile_collector/fleet_drift.prom
fi
exit "$rc"
```

Exported gauge families (single `# HELP` / `# TYPE` header, sorted series):

- `fleet_drift_sync_status{host,domain}` (`1`=Synced, `0`=OutOfSync, `-1`=Unknown)
- `fleet_drift_health_status{host,domain}` (`1`=Healthy, `0`=Degraded, `-1`=Unknown)
- `fleet_drift_diffs_total{host,domain}`
- `fleet_drift_ignored_total{host,domain}`
- `fleet_drift_host_error{host}` (`0`=ok, `1`=error)
- `fleet_drift_last_run_timestamp_seconds{host}`

---

## Sample Output

**Captured directly from `fleet-drift validate --inventory examples/inventory.yml --host-topology examples/host-topology.yml --format json`** (exit `0`):

```json
{
  "host": "inventory",
  "valid": true,
  "issues": []
}
```

**Captured directly from `fleet-drift check --fleet examples/fleet.yml --format text --timeout 2s`** (exit `1`, unreachable synthetic example hosts isolated per host):

```text
fleet-drift fleet sync=Unknown health=Degraded hosts=3 synced=0 out_of_sync=0 unknown=0 degraded=0 errors=3 total_diffs=0 ignored=0
host=app-01 sync=Unknown health=Degraded error="ssh collect failed: exit status 255 (stderr: ssh: Could not resolve hostname app-01.example.internal: Name or service not known)"
host=db-01 sync=Unknown health=Degraded error="ssh collect failed: exit status 255 (stderr: ssh: Could not resolve hostname db-01.example.internal: Name or service not known)"
host=edge-01 sync=Unknown health=Degraded error="ssh collect failed: exit status 255 (stderr: ssh: Could not resolve hostname edge-01.example.internal: Name or service not known)"
```

**Illustrative single-host drift report (`--format text`, exit `2` — matches `app.FormatReportText` format):**

```text
fleet-drift report host=app-01 sync=OutOfSync health=Healthy matched=14 drifted=1 missing=0 ignored=1 total_diffs=1
  domain=pkg sync=OutOfSync health=Healthy matched=2 drifted=1 missing=0 ignored=1
    [drifted] pkg/package/caddy.version expected="2.9.1-1" actual="2.9.0-1"
    [ignored:drifted] pkg/package/nftables.version expected="1.1.1-1" actual="1.1.0-1"
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean — all checked hosts and domains are `Synced` and `Healthy` with zero host errors |
| `1` | Operational/usage error — invalid CLI flags/config, unsafe `--profile`, or any host error (`ErrorHosts > 0`) in `--fleet` mode |
| `2` | Drift, validation issues, or policy violation — zero operational errors, but at least one issue or non-`Synced`/non-`Healthy` domain |

---

## Security & Sudoers Model

- **Zero shell execution**: all host commands run via `exec.CommandContext(ctx, absBinary, fixedArgs...)` with explicit timeouts.
- **No wildcard `sudo` rules**: [`examples/95-fleet-drift.sudoers`](examples/95-fleet-drift.sudoers) uses exact fixed-argv matching and `Defaults!/usr/local/sbin/fleet-drift !setenv`, compatible with both classic `sudo` and **`sudo-rs`** (verified with `visudo -cf`).
- **Recursive profile guard**: `--profile` enforces canonical paths under `/etc/fleet-drift/`, `os.OpenRoot` + `root.Lstat` + `O_NOFOLLOW`, UID `0` ownership, regular leaf file, and no group/world write bits (`mode & 0o022 == 0`) on the base directory, every intermediate subdirectory, and the leaf file.
- **SSH injection guards**: `SSHRunner` validates target host aliases, canonical collector binary paths, and remote `--profile` paths with `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ConnectTimeout=10`, and `--`.
- **Redaction before output**: `domain.Redact` strips URL credentials, tokens, private keys, SCRAM hashes, passwords, and inline secret assignments from diffs, errors, and formatted reports.

Read the full threat model and private vulnerability reporting process in [SECURITY.md](SECURITY.md).

---

## Highlights in `v0.4.0`

Strictly read-only release hardening and full bare-metal fleet parity:

- **10th domain (`files`)**: `audited_files`, `absent_paths`, `declared_binaries`, and `backup_freshness` with `.sha256` sidecar checks.
- **Per-domain fault isolation & fleet deadline**: `Snapshot.DomainErrors` isolates failing collectors without aborting healthy siblings, and `--fleet-timeout` (default `5m`) returns partial fleet reports on deadline expiry.
- **Expanded `systemd`, `docker`, and `pkg` parity**: slice `MemoryLow`, unit `LoadState`/`UnitFileState`/`OnFailure`/`Nice`/`StateDirectory`/redacted `Environment`, timer `OnCalendar`/`Persistent`/`RandomizedDelayUSec`/`OnBootSec`/`OnUnitActiveSec`; Docker `image_prefix`, `min_memory_bytes`, redacted `healthcheck_substring`, and `sandbox_invariants` (memory limits, allowlist, exited rollback containers & `retain_until`); `pkg` `manual_packages`, `kernel_waiver`, and `max_pending_security_updates`.
- **In-process streaming SHA-256 (`O_NOFOLLOW|O_NONBLOCK`)**: `nginx` and `caddy` collectors hash managed files directly in-process, closing the `stat -> /usr/bin/sha256sum` TOCTOU window.
- **Audit hardening**: PG 16+ floor, forced `C` locale, bounded command/SSH output buffers, and `StatusExecutor` preservation of `systemctl is-active` states.

---

## Documentation & Community

- [Architecture & JSON v1 Schema](docs/ARCHITECTURE.md)
- [Changelog](CHANGELOG.md)
- [Examples](examples/) (`inventory.yml`, `host-topology.yml`, `profile.yml`, `fleet.yml`, `95-fleet-drift.sudoers`)
- [Contributing Guide](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [MIT License](LICENSE)
