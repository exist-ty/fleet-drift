package transport

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

const (
	// DefaultCollectorBin is the root-owned installed path of fleet-drift on managed hosts.
	DefaultCollectorBin = "/usr/local/sbin/fleet-drift"
	// DefaultSSHTimeout bounds a single remote read-only collect invocation.
	DefaultSSHTimeout = 60 * time.Second
	maxSSHStdoutBytes = 32 << 20
	maxSSHStderrBytes = 1 << 20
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

var (
	sshTargetRe    = regexp.MustCompile(`^(?:[A-Za-z0-9_][A-Za-z0-9._-]{0,31}@)?[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	collectorBinRe = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
	profilePathRe  = regexp.MustCompile(`^/etc/fleet-drift/[A-Za-z0-9._/-]+\.ya?ml$`)
)

// SSHRunner invokes the remote root-owned read-only collector over SSH with fixed argv.
type SSHRunner struct {
	Target       string
	CollectorBin string
	ProfilePath  string
	Timeout      time.Duration
	ExecFn       func(ctx context.Context, name string, args ...string) ([]byte, error)
}

var _ Runner = (*SSHRunner)(nil)

// ValidateSSHTarget validates an SSH host alias or user@host without shell metacharacters.
func ValidateSSHTarget(target string) error {
	if !sshTargetRe.MatchString(target) {
		return fmt.Errorf("invalid SSH target %q", target)
	}
	return nil
}

// ValidateCollectorBin validates an absolute path to the remote collector binary.
func ValidateCollectorBin(bin string) error {
	if !collectorBinRe.MatchString(bin) || strings.Contains(bin, "//") {
		return fmt.Errorf("invalid collector binary path %q", bin)
	}
	for _, seg := range strings.Split(bin, "/") {
		if seg == ".." || seg == "." {
			return fmt.Errorf("collector binary path %q must not contain traversal segments", bin)
		}
	}
	if filepath.Clean(bin) != bin {
		return fmt.Errorf("collector binary path %q must be canonical", bin)
	}
	return nil
}

// ValidateProfilePath validates a remote collector profile path under /etc/fleet-drift/.
func ValidateProfilePath(path string) error {
	if !profilePathRe.MatchString(path) || strings.Contains(path, "//") || strings.Contains(path, "..") {
		return fmt.Errorf("invalid remote profile path %q", path)
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("remote profile path %q must not contain traversal segments", path)
		}
	}
	if filepath.Clean(path) != path {
		return fmt.Errorf("remote profile path %q must be canonical", path)
	}
	return nil
}

// BuildArgs builds the fixed argv for SSH execution after strict validation.
func (s *SSHRunner) BuildArgs(domains []domain.Domain) ([]string, error) {
	if err := ValidateSSHTarget(s.Target); err != nil {
		return nil, err
	}
	bin := s.CollectorBin
	if bin == "" {
		bin = DefaultCollectorBin
	}
	if err := ValidateCollectorBin(bin); err != nil {
		return nil, err
	}
	if s.ProfilePath != "" {
		if err := ValidateProfilePath(s.ProfilePath); err != nil {
			return nil, err
		}
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("at least one domain is required")
	}
	seen := make(map[domain.Domain]bool, len(domains))
	parts := make([]string, 0, len(domains))
	for _, d := range domains {
		parsed, err := domain.ParseDomain(string(d))
		if err != nil {
			return nil, err
		}
		if !seen[parsed] {
			seen[parsed] = true
			parts = append(parts, string(parsed))
		}
	}
	domainArg := strings.Join(parts, ",")
	if len(parts) == len(domain.AllDomains()) {
		domainArg = "all"
	}
	args := []string{
		"-T",
		"-n",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=10",
		"-o", "ServerAliveCountMax=3",
		"-o", "ClearAllForwardings=yes",
		"--",
		s.Target,
		"sudo", "-n", bin, "collect", "--domain", domainArg,
	}
	if s.ProfilePath != "" {
		args = append(args, "--profile", s.ProfilePath)
	}
	return args, nil
}

// Collect runs the remote collector over read-only SSH and strictly decodes JSON v1 output.
func (s *SSHRunner) Collect(ctx context.Context, domains []domain.Domain) (*domain.Snapshot, error) {
	args, err := s.BuildArgs(domains)
	if err != nil {
		return nil, err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = DefaultSSHTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var stdout []byte
	if s.ExecFn != nil {
		stdout, err = s.ExecFn(runCtx, "ssh", args...)
	} else {
		cmd := exec.CommandContext(runCtx, "ssh", args...)
		outBuf := &limitedBuffer{limit: maxSSHStdoutBytes}
		errBuf := &limitedBuffer{limit: maxSSHStderrBytes}
		cmd.Stdout = outBuf
		cmd.Stderr = errBuf
		err = cmd.Run()
		if err != nil {
			return nil, fmt.Errorf("ssh collect failed: %w (stderr: %s)", err, domain.Redact(strings.TrimSpace(errBuf.String())))
		}
		if outBuf.exceeded {
			return nil, fmt.Errorf("ssh collect stdout exceeded %d bytes", maxSSHStdoutBytes)
		}
		stdout = outBuf.Bytes()
	}
	if err != nil {
		return nil, fmt.Errorf("ssh collect failed: %w", err)
	}
	return DecodeSnapshotBytes(stdout)
}
