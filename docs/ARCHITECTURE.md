# Architecture — `fleet-drift`

## Design It Twice: Unified Binary vs Split Collector/Checker

Two designs were evaluated:

1. **Two separate binaries (`fleet-drift-collect` + `fleet-drift-check`)**
   - Separate build artifacts, duplicated JSON v1 schema and parsers, two release pipelines, two version-skew risks when host collector lags CI checker.
2. **One unified static binary (`fleet-drift`) with explicit subcommands (`collect`, `validate`, `check`, `version`)** (selected)
   - One CGO-free static binary built and verified once in CI.
   - Deployed on hosts at `/usr/local/sbin/fleet-drift` (`0750 root:root`), invoked via narrow `sudoers` allowing only `collect --domain ...`.
   - Zero version skew between collector output and checker decoder (`DisallowUnknownFields()` + `schema_version: 1`).
   - Trade-off: host binary also links YAML inventory loader code, which is never executed by `collect` unless `--profile` is explicitly passed under `/etc/fleet-drift/`.

## Clean Architecture Layers

Dependencies point strictly inward toward `internal/domain`:

```
cmd/fleet-drift          (CLI flags, --fleet/--profile/--format, exit codes 0/1/2, slog)
        │
        ▼
internal/app             (Validate, Check, CheckFleet, text/JSON/Prometheus formatters)
   ├── internal/inventory (strict YAML loaders for host_vars, topology, multi-schema docker, fleet.yml)
   ├── internal/transport (Runner interface: FileRunner, SSHRunner)
   └── internal/collect   (host-side fixed-argv collector + recursive profile guard)
        │
        ▼
internal/domain          (pure stdlib types, parsers, validators, comparators, redact, fleet totals)
```

`TestDomainPackagePurity` parses every non-test `.go` file in `internal/domain` with `go/parser` and fails if any outer package, `os/exec`, `net`, `os`, `syscall`, `gopkg.in/yaml.v3`, or `golang.org/x/sync/errgroup` is imported.

## JSON v1 Snapshot Schema

Emitted by `fleet-drift collect`, decoded strictly with `DisallowUnknownFields()` by `FileRunner` and `SSHRunner`:

```json
{
  "schema_version": 1,
  "host": "db-01",
  "collected_at": "2026-12-27T09:00:00Z",
  "domains": ["host_topology", "systemd", "pkg", "docker", "postgres", "pgbouncer", "nginx", "server_configs", "caddy"],
  "host_topology": { "listeners": [], "fstab_mounts": [], "live_mounts": [], "swap_devices": [], "swap_links": {}, "docker_volumes": [] },
  "systemd": { "failed_units": [], "units": [] },
  "pkg": { "packages": [], "sources": {}, "pins": {}, "security_upgradable": [] },
  "docker": { "containers": [] },
  "postgres": { "clusters": [] },
  "pgbouncer": { "stats": {}, "etc_entries": [] },
  "nginx": { "files": {}, "conf_dir_entries": [] },
  "server_configs": { "redis": {}, "pgbackrest": {}, "prometheus": {}, "vector": {}, "sysctl": {}, "logrotate": {}, "ufw": {}, "airflow": {} },
  "caddy": { "files": {}, "tls_certs": {} }
}
```

Exit codes: `0` clean, `2` drift or policy violation, `1` operational/usage error (or any host error in `--fleet` mode).

## Multi-Host Fleet Execution

`check --fleet <fleet.yml>` loads a strict YAML manifest (`KnownFields(true)`, no trailing YAML documents), resolves relative paths against the manifest directory, validates each host, and invokes `app.CheckFleet` with `errgroup.WithContext` and `SetLimit(concurrency)` (default `4`, max `32`, strictly 1 SSH connection per host). Per-host operational errors are redacted and isolated into `HostReport.Error` so healthy siblings finish; parent context cancellation aborts promptly.

## Collector Security Contract

- **No shell execution**: every subprocess runs through `exec.CommandContext(ctx, absBinary, fixedArgs...)` with a 30s per-command timeout. Zero `sh -c`, zero shell interpolation.
- **No user-supplied paths/flags**: `SSHRunner` validates target host alias (`^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`), canonical collector path, and optional remote `--profile` path (`^/etc/fleet-drift/[A-Za-z0-9._/-]+\.ya?ml$`, no `..` or `//`) before constructing fixed argv with `BatchMode=yes`, `StrictHostKeyChecking=yes`, and `--`. Domains are deduplicated preserving order before checking `len == len(AllDomains())`.
- **Recursive profile guard**: `--profile` rejects relative paths, `..` traversal, paths outside `/etc/fleet-drift/`, symlinks (leaf and any intermediate directory), non-regular leaf files, non-root ownership, and group/world-writable modes (`mode & 0o022 != 0`) across base dir, every intermediate subdirectory, and leaf file via `os.OpenRoot` + `root.Lstat` + `O_NOFOLLOW`.
- **No container secrets**: `docker inspect` uses a hardcoded safe JSON template containing only `id`, `name`, `image`, `state`, `status`, `health`, `healthcheck_test`, `restart_policy`, `memory_bytes`, `memory_swap_bytes`, `nano_cpus`, `pids_limit`, `cgroup_parent`, `oom_score_adj`, and `stop_timeout_seconds`. `.Config.Env`, `.Mounts`, `.HostConfig.Binds`, and raw inspect payloads are never collected or accepted; `healthcheck_test` is passed through `domain.Redact` before storage.
- **Redaction before output**: `domain.Redact` uses pure RE2 patterns with `(?i)` to strip URL credentials, bearer tokens, bot/VCS/cloud tokens, PEM/age private keys, SCRAM hashes, passwords, and inline secret assignments.
- **Strict APT pin policy**: rejects duplicate keys in an APT preference stanza, empty package lists, wildcards / non-allowlisted repo packages > 100, `Pin: version 19.*` > 100 for `libpq5`/`postgresql*`, and `Pin: version ...` on wildcard `*`.

## Argo CD Parallels & Deliberate Non-Goals

`fleet-drift` borrows four small Go primitives from Argo CD without importing its platform weight:

1. **Two-axis status (`SyncStatus` / `HealthStatus`)**: `Synced`/`OutOfSync`/`Unknown` tracks config drift separately from `Healthy`/`Degraded`/`Unknown` (failed units, unhealthy containers, `reboot_required`, expired ignore rules). Concrete drift wins over `Unknown`; missing snapshots alone stay `Unknown` (never false `OutOfSync`); `Degraded` wins over `Unknown`.
2. **Canonical `ResourceKey` (`domain/kind/name`)**: every `Diff` carries a deterministic `ResourceKey` used for sorting, reporting, and ignore-rule matching.
3. **Dated `IgnoreRule` (`drift_ignores:`)**: exceptions require both a `reason` and an inclusive UTC `YYYY-MM-DD` `expires`. Active rules suppress exit code `2` while staying visible in `ignored_diffs`; expired rules refuse to suppress drift and emit `expired_ignore` (`HealthDegraded` + `OutOfSync`).
4. **Strict `collect`/`check` trust boundary**: the root-owned collector emits fixed-schema, redacted JSON v1 with zero shell execution and zero `.Config.Env` reads; the checker decodes strictly with `DisallowUnknownFields()`.

Deliberate non-goals:
- No long-running daemon, Redis cache, database, or web UI — CI/CLI execution only.
- No autonomous mutation or auto-remediation on bare-metal hosts — manual GitOps apply only.
- Zero wildcard `sudo` rules on managed hosts.

## Migration Map

| Legacy `infra-repo` script | Target `fleet-drift` domain | Status |
|---|---|---|
| `scripts/host_topology_drift_check.py` | `host_topology` | Implemented |
| `scripts/systemd_drift_check.py` | `systemd` | Implemented |
| `scripts/pkg_drift_check.py` | `pkg` | Implemented |
| Container checks (`container_caps` / `expected_containers`) | `docker` | Implemented (multi-schema adapter) |
| `scripts/fleet_drift_check.py` | `fleet-drift check --fleet` | Implemented |
| `scripts/pg_drift_check.py` | `postgres` | Implemented |
| `scripts/pgbouncer_drift_check.py` | `pgbouncer` | Implemented |
| `scripts/nginx_drift_check.py` | `nginx` | Implemented |
| `scripts/server_configs_drift_check.py` | `server_configs` | Implemented |
| Edge proxy checks (`caddy_config`) | `caddy` | Implemented |
| `roles/drift_collector/files/legacy-drift-collect` | `/usr/local/sbin/fleet-drift collect` | Rollout planned |
