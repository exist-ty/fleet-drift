// Package collect implements the host-side read-only drift collector.
// Every external command uses fixed argv via exec.CommandContext with bounded timeouts —
// zero sh -c, zero user-supplied paths/flags/format strings, and zero container env reads.
package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
	"github.com/exist-ty/fleet-drift/internal/transport"
)

const (
	defaultCommandTimeout   = 30 * time.Second
	maxConcurrentCollectors = 10
	maxCommandStdoutBytes   = 16 << 20
	maxCommandStderrBytes   = 1 << 20
)

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.exceeded = true
		return len(p), nil
	}
	if len(p) > rem {
		b.buf.Write(p[:rem])
		b.exceeded = true
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *limitedBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

func (b *limitedBuffer) String() string {
	return b.buf.String()
}

func cLocaleEnv(base []string) []string {
	env := make([]string, 0, len(base)+3)
	for _, entry := range base {
		if strings.HasPrefix(entry, "LC_") || strings.HasPrefix(entry, "LANG=") || strings.HasPrefix(entry, "LANGUAGE=") {
			continue
		}
		env = append(env, entry)
	}
	return append(env, "LC_ALL=C", "LANG=C", "LANGUAGE=C")
}

// CommandExecutor executes one fixed-argv command without a shell.
type CommandExecutor interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// StatusExecutor is an optional extension of CommandExecutor that captures exit codes
// for syntax-check commands like `nginx -t` without treating non-zero exit as a transport error.
type StatusExecutor interface {
	RunWithStatus(ctx context.Context, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)
}

// ExecRunner runs commands via os/exec with bounded per-command timeouts.
type ExecRunner struct {
	Timeout time.Duration
}

var (
	_ CommandExecutor = (*ExecRunner)(nil)
	_ StatusExecutor  = (*ExecRunner)(nil)
)

// Run executes name with args directly (never through a shell).
func (e *ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.Env = cLocaleEnv(os.Environ())
	outBuf := &limitedBuffer{limit: maxCommandStdoutBytes}
	errBuf := &limitedBuffer{limit: maxCommandStderrBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("command %s failed: %w (stderr: %s)", name, err, domain.Redact(strings.TrimSpace(errBuf.String())))
	}
	if outBuf.exceeded {
		return nil, fmt.Errorf("command %s stdout exceeded %d bytes", name, maxCommandStdoutBytes)
	}
	return outBuf.Bytes(), nil
}

// RunWithStatus executes name with args directly and returns stdout, stderr, and exit code.
func (e *ExecRunner) RunWithStatus(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	timeout := e.Timeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(cmdCtx, name, args...)
	cmd.Env = cLocaleEnv(os.Environ())
	outBuf := &limitedBuffer{limit: maxCommandStdoutBytes}
	errBuf := &limitedBuffer{limit: maxCommandStderrBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	err := cmd.Run()
	if outBuf.exceeded {
		return outBuf.Bytes(), errBuf.Bytes(), -1, fmt.Errorf("command %s stdout exceeded %d bytes", name, maxCommandStdoutBytes)
	}
	if err == nil {
		return outBuf.Bytes(), errBuf.Bytes(), 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return outBuf.Bytes(), errBuf.Bytes(), exitErr.ExitCode(), nil
	}
	return outBuf.Bytes(), errBuf.Bytes(), -1, fmt.Errorf("command %s failed: %w", name, err)
}

// Collector gathers read-only JSON v1 snapshots for one or more domains.
type Collector struct {
	Exec    CommandExecutor
	Profile *Profile
	Now     func() time.Time
}

var _ transport.Runner = (*Collector)(nil)

func dedupDomains(domains []domain.Domain) []domain.Domain {
	seen := make(map[domain.Domain]bool, len(domains))
	out := make([]domain.Domain, 0, len(domains))
	for _, d := range domains {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// Collect executes read-only collectors concurrently for the requested domains and returns a Snapshot.
// Each domain writes to its own dedicated local pointer; errors are isolated per domain in DomainErrors
// so healthy sibling domains complete unless every requested domain fails.
func (c *Collector) Collect(ctx context.Context, domains []domain.Domain) (*domain.Snapshot, error) {
	if len(domains) == 0 {
		return nil, fmt.Errorf("at least one domain is required")
	}
	uniqueDomains := dedupDomains(domains)

	exec := c.Exec
	if exec == nil {
		exec = &ExecRunner{Timeout: defaultCommandTimeout}
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	prof := c.Profile
	if prof == nil {
		prof = &Profile{}
	}

	host, err := os.Hostname()
	if err != nil {
		host = ""
	}

	var (
		ht *domain.HostTopologySnapshot
		sd *domain.SystemdSnapshot
		pk *domain.PkgSnapshot
		dk *domain.DockerSnapshot
		pg *domain.PostgresSnapshot
		pb *domain.PgBouncerSnapshot
		nx *domain.NginxSnapshot
		sc *domain.ServerConfigsSnapshot
		cd *domain.CaddySnapshot
		fl *domain.FilesSnapshot

		mu           sync.Mutex
		domainErrors = make(map[domain.Domain]string)
		succeeded    int
		wg           sync.WaitGroup
	)

	recordErr := func(d domain.Domain, dErr error) {
		mu.Lock()
		domainErrors[d] = domain.Redact(dErr.Error())
		mu.Unlock()
	}
	recordOK := func() {
		mu.Lock()
		succeeded++
		mu.Unlock()
	}

	sem := make(chan struct{}, maxConcurrentCollectors)

	for _, dom := range uniqueDomains {
		d := dom
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				recordErr(d, ctx.Err())
				return
			}
			defer func() { <-sem }()

			if err := ctx.Err(); err != nil {
				recordErr(d, err)
				return
			}

			var dErr error
			switch d {
			case domain.DomainHostTopology:
				res, err := collectHostTopology(ctx, exec, prof)
				if err != nil {
					dErr = fmt.Errorf("collect host_topology: %w", err)
				} else {
					ht = res
				}
			case domain.DomainSystemd:
				res, err := collectSystemd(ctx, exec, prof)
				if err != nil {
					dErr = fmt.Errorf("collect systemd: %w", err)
				} else {
					sd = res
				}
			case domain.DomainPkg:
				res, err := collectPkg(ctx, exec)
				if err != nil {
					dErr = fmt.Errorf("collect pkg: %w", err)
				} else {
					pk = res
				}
			case domain.DomainDocker:
				res, err := collectDocker(ctx, exec)
				if err != nil {
					dErr = fmt.Errorf("collect docker: %w", err)
				} else {
					dk = res
				}
			case domain.DomainPostgres:
				res, err := collectPostgres(ctx, exec, prof)
				if err != nil {
					dErr = fmt.Errorf("collect postgres: %w", err)
				} else {
					pg = res
				}
			case domain.DomainPgBouncer:
				res, err := collectPgBouncer(ctx, exec, prof)
				if err != nil {
					dErr = fmt.Errorf("collect pgbouncer: %w", err)
				} else {
					pb = res
				}
			case domain.DomainNginx:
				res, err := collectNginx(ctx, exec, prof)
				if err != nil {
					dErr = fmt.Errorf("collect nginx: %w", err)
				} else {
					nx = res
				}
			case domain.DomainServerConfigs:
				res, err := collectServerConfigs(ctx, exec, prof)
				if err != nil {
					dErr = fmt.Errorf("collect server_configs: %w", err)
				} else {
					sc = res
				}
			case domain.DomainCaddy:
				res, err := collectCaddy(ctx, exec, prof, now)
				if err != nil {
					dErr = fmt.Errorf("collect caddy: %w", err)
				} else {
					cd = res
				}
			case domain.DomainFiles:
				res, err := collectFiles(ctx, exec, prof, now)
				if err != nil {
					dErr = fmt.Errorf("collect files: %w", err)
				} else {
					fl = res
				}
			default:
				dErr = fmt.Errorf("unsupported domain %q", d)
			}
			if dErr != nil {
				recordErr(d, dErr)
				return
			}
			recordOK()
		}()
	}
	wg.Wait()

	if succeeded == 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		keys := slices.Sorted(maps.Keys(domainErrors))
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, domainErrors[k])
		}
		return nil, fmt.Errorf("all domains failed: %s", strings.Join(parts, "; "))
	}

	if len(domainErrors) == 0 {
		domainErrors = nil
	}

	return &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Host:          host,
		CollectedAt:   now().UTC(),
		Domains:       uniqueDomains,
		HostTopology:  ht,
		Systemd:       sd,
		Pkg:           pk,
		Docker:        dk,
		Postgres:      pg,
		PgBouncer:     pb,
		Nginx:         nx,
		ServerConfigs: sc,
		Caddy:         cd,
		Files:         fl,
		DomainErrors:  domainErrors,
	}, nil
}
