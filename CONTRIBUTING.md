# Contributing to `fleet-drift`

Thank you for contributing to `fleet-drift`. This repository keeps dependencies minimal (standard library plus two direct dependencies: `golang.org/x/sync` and `gopkg.in/yaml.v3`) and enforces strict read-only security boundaries.

## Development Setup

- **Go**: `1.27.0` or newer (`GOTOOLCHAIN=local` is used in CI).
- **C compiler**: `gcc` (optional locally, required for `-race`).
- **Vulnerability scanner**: `golang.org/x/vuln/cmd/govulncheck@v1.11.0` (matches CI).

```bash
git clone https://github.com/exist-ty/fleet-drift.git
cd fleet-drift
go version
```

## Verification Commands

Run these before opening a pull request:

```bash
# Formatting check (must produce no output)
gofmt -l cmd internal

# Static analysis
go vet ./...

# Full test suite with race detector and zero skips
CGO_ENABLED=1 go test -v -race -count=1 ./... | tee /tmp/fleet-drift-test.log
test "$(grep -c -- '--- SKIP' /tmp/fleet-drift-test.log || true)" -eq 0
rm -f /tmp/fleet-drift-test.log

# Static binary build check
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /tmp/fleet-drift ./cmd/fleet-drift
/tmp/fleet-drift version
rm -f /tmp/fleet-drift

# Vulnerability scan
govulncheck ./...
```

If `gcc` is unavailable locally, run `CGO_ENABLED=0 go test -v -count=1 ./...` and note in the PR description that `-race` will run in CI.

## Architecture Invariants

Dependencies point strictly inward toward `internal/domain`:

- `internal/domain` must remain pure stdlib — no `os`, `os/exec`, `net`, `syscall`, `gopkg.in/yaml.v3`, or `golang.org/x/sync/errgroup`. `TestDomainPackagePurity` enforces this with `go/parser`.
- `internal/collect` runs external commands strictly via `exec.CommandContext(ctx, absBinary, fixedArgs...)` with explicit timeouts. Never invoke a shell (`sh -c`).
- Never collect or print secrets (no `.Config.Env`, `.Mounts`, `.HostConfig.Binds`, private keys, or credentials). Route all errors, healthcheck test strings, systemd `Environment=` values, and formatted outputs through `domain.Redact`.
- Preserve deterministic output ordering across text, JSON v1, and Prometheus exposition formats.

## Adding a New Domain Checklist

1. **Domain layer (`internal/domain/<name>.go` + `<name>_test.go`)**
   - Define `Target` and `Snapshot` structs, `Validate<Name>`, and `Compare<Name>`.
   - Register the domain constant in `internal/domain/types.go` (`AllDomains`, `ParseDomain`, help strings).
   - Emit canonical `ResourceKey` values (`domain/kind/name`) and use `Status` values recognized by `DomainResult.ComputeStatus()`.
   - Add unit tests covering clean state, drift, missing/unknown data, invalid configs, secret rejection, and redaction.
2. **Collector layer (`internal/collect/<name>.go`)**
   - Use only fixed-argv read-only commands with absolute paths and bounded timeouts.
   - Add any required profile fields to `collect.Profile` (`internal/collect/profile_guard.go`) with strict validation.
   - Wire into `Collector.Collect` (`internal/collect/collector.go`) and update `maxConcurrentCollectors` if needed.
3. **Inventory layer (`internal/inventory/loader.go`)**
   - Add strict YAML decoding and conversion into `domain.TargetInventory`.
   - Reject mutating flags (e.g., `apply_live: true`) and forbidden secret keys.
4. **App & CLI layer (`internal/app/`, `cmd/fleet-drift/main.go`)**
   - Wire validation and comparison in `internal/app/app.go` and update `maxConcurrentDomains` if needed.
   - Update CLI flag help text in `cmd/fleet-drift/main.go`.
   - Update `TestDomainPackagePurity` and end-to-end tests in `cmd/fleet-drift/main_test.go`.
5. **Docs & examples**
   - Update `README.md` (Domain Matrix) and `docs/ARCHITECTURE.md` (JSON v1 schema).
   - Update `examples/` if the new domain introduces user-facing manifest keys.

## Commits & Pull Requests

- Use **Conventional Commits** (`feat:`, `fix:`, `test:`, `refactor:`, `docs:`, `ci:`, `chore:`), keeping the subject line `<= 72` characters.
- Reference the related issue (for example, `Refs #12`).
- Keep changes small, focused, and strictly free of real hostnames, internal IP addresses, credentials, or production dumps.
- Complete the checklist in `.github/PULL_REQUEST_TEMPLATE.md` before requesting review.
