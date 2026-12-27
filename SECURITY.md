# Security Policy

`fleet-drift` is designed to run as a root-owned, strictly read-only collector on bare-metal Linux hosts and as a CI/CLI drift checker. Security vulnerabilities in the collector, profile guard, SSH transport, or secret redaction pipeline are treated as high priority.

## Supported Versions

| Version | Supported |
|---|---|
| `v0.4.x` (latest minor release) | Yes |
| `< v0.4.0` | No — please upgrade to the latest release |

## Security Model Summary

- **Zero shell execution**: Every host command runs directly via `exec.CommandContext(ctx, absBinary, fixedArgs...)` with explicit timeouts. Shell wrappers (`sh -c`) are prohibited.
- **Least-privilege `sudoers`**: Managed hosts expose only `/usr/local/sbin/fleet-drift` (`0750 root:root`) via narrow `sudoers` rules scoped to `collect --domain ...` (and an optional fixed `--profile` path). See [`examples/95-fleet-drift.sudoers`](examples/95-fleet-drift.sudoers) for a `sudo` / `sudo-rs` compatible template.
- **Strict collector profile guard**: When `--profile` is passed, `collect.LoadProfile` enforces:
  - absolute canonical path under `/etc/fleet-drift/`,
  - `os.OpenRoot` + `root.Lstat` + `syscall.O_NOFOLLOW` traversal,
  - non-symlink real directories and regular leaf file,
  - root ownership (UID `0`) and no group/world write bits (`mode & 0o022 == 0`) on the base directory, every intermediate subdirectory, and the leaf file,
  - strict YAML decoding (`KnownFields(true)`) and field validation.
- **SSH injection guards**: `transport.SSHRunner` validates the target host alias, canonical collector binary path, and remote `--profile` path (`^/etc/fleet-drift/[A-Za-z0-9._/-]+\.ya?ml$`, rejecting `..` and `//`) and passes `BatchMode=yes`, `StrictHostKeyChecking=yes`, `ConnectTimeout=10`, and `--`.
- **No container or file secrets**:
  - `docker inspect` uses a hardcoded safe JSON template — `.Config.Env`, `.Mounts`, and `.HostConfig.Binds` are never collected or accepted, and `.Config.Healthcheck.Test` is passed through `domain.Redact` before storage.
  - PgBouncer `userlist.txt` is streamed in memory (`O_NONBLOCK`) line-by-line to compute line count, role names, and SHA-256 digest (each line buffer is cleared immediately) without storing, returning, or logging credentials. TLS private keys are strictly stat-only.
  - `server_configs` rejects forbidden secret keys and refuses `server_configs_apply_live: true` / `server_configs_reload_services: true`.
- **Redaction before output**: `domain.Redact` uses pure RE2 patterns to strip URL credentials, bearer/cloud/VCS/bot tokens, PEM/age private keys, SCRAM hashes, passwords, and inline secret assignments from diffs, errors, and formatted reports.
- **Strict snapshot decoding**: `FileRunner` and `SSHRunner` decode JSON v1 snapshots with `DisallowUnknownFields()`.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues or pull requests.

Report vulnerabilities privately using **GitHub Security Advisories**:

- Open a private draft advisory at [`https://github.com/exist-ty/fleet-drift/security/advisories/new`](https://github.com/exist-ty/fleet-drift/security/advisories/new).

Include as much of the following as safe to share (redact all real secrets, hostnames, and IPs):

- Affected version or commit SHA (`fleet-drift version`).
- Component involved (e.g., `internal/collect`, `internal/transport`, `internal/domain/redact.go`).
- Minimal reproduction steps or synthetic test fixture.
- Potential impact (privilege escalation, command injection, symlink escape, secret disclosure, etc.).

## Response Expectations

- **Initial acknowledgment**: within 72 hours (best effort for an OSS project).
- **Triage & severity assessment**: within 7 days.
- **Fix & disclosure**: coordinated patch release on a new semver tag once a fix and regression test are verified.
