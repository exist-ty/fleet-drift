package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/exist-ty/fleet-drift/internal/app"
	"github.com/exist-ty/fleet-drift/internal/collect"
	"github.com/exist-ty/fleet-drift/internal/domain"
	"github.com/exist-ty/fleet-drift/internal/inventory"
	"github.com/exist-ty/fleet-drift/internal/transport"
)

const (
	exitOK    = 0
	exitError = 1
	exitDrift = 2
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	logger := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if len(args) == 0 {
		printUsage(stderr)
		return exitError
	}

	switch args[0] {
	case "version":
		if _, err := fmt.Fprintf(stdout, "fleet-drift %s (commit=%s date=%s schema=v%d)\n",
			version, commit, date, domain.SchemaVersion); err != nil {
			logger.Error("write version output", "err", err)
			return exitError
		}
		return exitOK
	case "collect":
		return runCollect(args[1:], stdout, stderr, logger)
	case "validate":
		return runValidate(args[1:], stdout, stderr, logger)
	case "check":
		return runCheck(args[1:], stdout, stderr, logger)
	case "-h", "--help", "help":
		printUsage(stdout)
		return exitOK
	default:
		logger.Error("unknown subcommand", "subcommand", args[0])
		printUsage(stderr)
		return exitError
	}
}

func printUsage(w io.Writer) {
	// Best-effort usage output; ignore write error only if stderr itself is closed.
	if _, err := fmt.Fprintln(w, "usage: fleet-drift <version|collect|validate|check> [flags]"); err != nil {
		return
	}
}

func runCollect(args []string, stdout, stderr io.Writer, logger *slog.Logger) int {
	fs := flag.NewFlagSet("collect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	domainFlag := fs.String("domain", "all", "comma-separated domains or 'all' (host_topology,systemd,pkg,docker,postgres,pgbouncer,nginx,server_configs,caddy,files)")
	profilePath := fs.String("profile", "", "optional root-owned collector profile under /etc/fleet-drift/")
	timeoutFlag := fs.Duration("timeout", 90*time.Second, "overall collector timeout")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() > 0 {
		logger.Error("unexpected positional arguments", "args", strings.Join(fs.Args(), ","))
		return exitError
	}

	if *timeoutFlag <= 0 {
		logger.Error("invalid --timeout", "err", "timeout must be positive")
		return exitError
	}

	domains, err := domain.ParseDomains(*domainFlag)
	if err != nil {
		logger.Error("invalid --domain", "err", err)
		return exitError
	}

	var prof *collect.Profile
	if *profilePath != "" {
		prof, err = collect.LoadProfile(*profilePath)
		if err != nil {
			logger.Error("unsafe or invalid --profile", "err", err)
			return exitError
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	collector := &collect.Collector{
		Exec:    &collect.ExecRunner{Timeout: 30 * time.Second},
		Profile: prof,
	}
	snap, err := collector.Collect(ctx, domains)
	if err != nil {
		logger.Error("collect failed", "err", domain.Redact(err.Error()))
		return exitError
	}
	if err := app.WriteJSON(stdout, snap); err != nil {
		logger.Error("encode snapshot json", "err", err)
		return exitError
	}
	return exitOK
}

func runValidate(args []string, stdout, stderr io.Writer, logger *slog.Logger) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	invPath := fs.String("inventory", "", "path to host_vars YAML file")
	topoPath := fs.String("host-topology", "", "path to roles/host_topology/vars YAML file")
	dockerPath := fs.String("docker-inventory", "", "optional path to docker baseline YAML file")
	serverConfigsPath := fs.String("server-configs", "", "optional path to roles/server_configs/vars YAML file")
	format := fs.String("format", "text", "output format: text or json")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() > 0 {
		logger.Error("unexpected positional arguments", "args", strings.Join(fs.Args(), ","))
		return exitError
	}

	if *format != "text" && *format != "json" {
		logger.Error("invalid --format", "format", *format)
		return exitError
	}

	inv, err := inventory.Load(inventory.LoadOptions{
		HostVarsPath:      *invPath,
		HostTopologyPath:  *topoPath,
		DockerPath:        *dockerPath,
		ServerConfigsPath: *serverConfigsPath,
	})
	if err != nil {
		logger.Error("load inventory failed", "err", domain.Redact(err.Error()))
		return exitError
	}

	issues := app.Validate(inv)
	if *format == "json" {
		payload := struct {
			Host   string                   `json:"host"`
			Valid  bool                     `json:"valid"`
			Issues []domain.ValidationIssue `json:"issues"`
		}{
			Host:   inv.Host,
			Valid:  len(issues) == 0,
			Issues: issues,
		}
		if payload.Issues == nil {
			payload.Issues = []domain.ValidationIssue{}
		}
		if err := app.WriteJSON(stdout, payload); err != nil {
			logger.Error("write validate json", "err", err)
			return exitError
		}
	} else {
		if len(issues) == 0 {
			if _, err := fmt.Fprintf(stdout, "validate ok host=%s\n", inv.Host); err != nil {
				logger.Error("write validate output", "err", err)
				return exitError
			}
		} else {
			for _, issue := range issues {
				if _, err := fmt.Fprintln(stderr, domain.Redact(issue.String())); err != nil {
					logger.Error("write validate issue", "err", err)
					return exitError
				}
			}
		}
	}
	if len(issues) > 0 {
		return exitDrift
	}
	return exitOK
}

func runCheck(args []string, stdout, stderr io.Writer, logger *slog.Logger) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fleetPath := fs.String("fleet", "", "path to multi-host fleet YAML manifest")
	concurrency := fs.Int("concurrency", 0, "max concurrent hosts in --fleet mode (0=use manifest/default 4, max 32)")
	invPath := fs.String("inventory", "", "path to host_vars YAML file")
	topoPath := fs.String("host-topology", "", "path to roles/host_topology/vars YAML file")
	dockerPath := fs.String("docker-inventory", "", "optional path to docker baseline YAML file")
	serverConfigsPath := fs.String("server-configs", "", "optional path to roles/server_configs/vars YAML file")
	domainFlag := fs.String("domain", "all", "comma-separated domains or 'all'")
	snapshotPath := fs.String("snapshot", "", "path to JSON v1 snapshot file (offline mode)")
	sshTarget := fs.String("ssh", "", "read-only SSH target alias or user@host")
	profilePath := fs.String("profile", "", "optional remote collector profile path under /etc/fleet-drift/ (with --ssh)")
	collectorBin := fs.String("collector-bin", transport.DefaultCollectorBin, "remote root-owned fleet-drift binary path")
	format := fs.String("format", "text", "output format: text, json, or prom")
	timeoutFlag := fs.Duration("timeout", 90*time.Second, "per-host check timeout (overridable per host in fleet.yml)")
	fleetTimeoutFlag := fs.Duration("fleet-timeout", 5*time.Minute, "overall fleet check timeout (with --fleet)")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	if fs.NArg() > 0 {
		logger.Error("unexpected positional arguments", "args", strings.Join(fs.Args(), ","))
		return exitError
	}

	fleetTimeoutSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "fleet-timeout" {
			fleetTimeoutSet = true
		}
	})

	if *timeoutFlag <= 0 {
		logger.Error("invalid --timeout", "err", "timeout must be positive")
		return exitError
	}
	if *fleetTimeoutFlag <= 0 {
		logger.Error("invalid --fleet-timeout", "err", "fleet-timeout must be positive")
		return exitError
	}
	if *format != "text" && *format != "json" && *format != "prom" {
		logger.Error("invalid --format", "format", *format)
		return exitError
	}
	if *concurrency < 0 || *concurrency > inventory.MaxFleetConcurrency {
		logger.Error("invalid --concurrency", "concurrency", *concurrency)
		return exitError
	}

	if *fleetPath != "" {
		if *invPath != "" || *topoPath != "" || *dockerPath != "" || *serverConfigsPath != "" || *snapshotPath != "" || *sshTarget != "" || *profilePath != "" || *domainFlag != "all" {
			logger.Error("--fleet cannot be combined with single-host flags (--inventory, --host-topology, --docker-inventory, --server-configs, --snapshot, --ssh, --profile, --domain)")
			return exitError
		}
		return runCheckFleet(*fleetPath, *concurrency, *collectorBin, *format, *timeoutFlag, *fleetTimeoutFlag, stdout, logger)
	}

	if fleetTimeoutSet {
		logger.Error("--fleet-timeout is only valid with --fleet")
		return exitError
	}
	if *concurrency != 0 {
		logger.Error("--concurrency is only valid with --fleet")
		return exitError
	}
	if (*snapshotPath == "" && *sshTarget == "") || (*snapshotPath != "" && *sshTarget != "") {
		logger.Error("exactly one of --snapshot or --ssh is required")
		return exitError
	}
	if *profilePath != "" && *snapshotPath != "" {
		logger.Error("--profile is only valid with --ssh")
		return exitError
	}
	if *profilePath != "" {
		if err := transport.ValidateProfilePath(*profilePath); err != nil {
			logger.Error("invalid --profile", "err", err)
			return exitError
		}
	}

	domains, err := domain.ParseDomains(*domainFlag)
	if err != nil {
		logger.Error("invalid --domain", "err", err)
		return exitError
	}

	inv, err := inventory.Load(inventory.LoadOptions{
		HostVarsPath:      *invPath,
		HostTopologyPath:  *topoPath,
		DockerPath:        *dockerPath,
		ServerConfigsPath: *serverConfigsPath,
	})
	if err != nil {
		logger.Error("load inventory failed", "err", domain.Redact(err.Error()))
		return exitError
	}

	issues := app.Validate(inv)
	if len(issues) > 0 {
		for _, issue := range issues {
			if _, err := fmt.Fprintln(stderr, domain.Redact(issue.String())); err != nil {
				logger.Error("write validate issue", "err", err)
				return exitError
			}
		}
		return exitDrift
	}

	var runner transport.Runner
	if *snapshotPath != "" {
		runner = &transport.FileRunner{Path: *snapshotPath}
	} else {
		runner = &transport.SSHRunner{
			Target:       *sshTarget,
			CollectorBin: *collectorBin,
			ProfilePath:  *profilePath,
			Timeout:      *timeoutFlag,
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeoutFlag)
	defer cancel()

	report, err := app.Check(ctx, inv, runner, domains)
	if err != nil {
		logger.Error("check failed", "err", domain.Redact(err.Error()))
		return exitError
	}

	switch *format {
	case "json":
		if err := app.WriteJSON(stdout, report); err != nil {
			logger.Error("encode report json", "err", err)
			return exitError
		}
	case "prom":
		if _, err := io.WriteString(stdout, app.FormatReportProm(report)); err != nil {
			logger.Error("write report prom", "err", err)
			return exitError
		}
	default:
		if _, err := io.WriteString(stdout, app.FormatReportText(report)); err != nil {
			logger.Error("write report output", "err", err)
			return exitError
		}
	}
	if report.HasDrift() || report.SyncStatus != domain.SyncSynced || report.HealthStatus != domain.HealthHealthy {
		return exitDrift
	}
	return exitOK
}

func runCheckFleet(fleetPath string, concurrency int, defaultCollectorBin, format string, hostTimeoutDefault, fleetTimeout time.Duration, stdout io.Writer, logger *slog.Logger) int {
	cfg, err := inventory.LoadFleet(fleetPath)
	if err != nil {
		logger.Error("load fleet config failed", "err", domain.Redact(err.Error()))
		return exitError
	}
	effConcurrency := cfg.Concurrency
	if concurrency > 0 {
		effConcurrency = concurrency
	}

	jobs := make([]app.FleetHostJob, 0, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		hostTimeout := h.ParsedTimeout
		if hostTimeout <= 0 {
			hostTimeout = hostTimeoutDefault
		}
		job := app.FleetHostJob{
			Host:    h.Name,
			Domains: h.ParsedDomains,
			Timeout: hostTimeout,
		}
		inv, err := inventory.Load(inventory.LoadOptions{
			HostVarsPath:      h.Inventory,
			HostTopologyPath:  h.HostTopology,
			DockerPath:        h.DockerInventory,
			ServerConfigsPath: h.ServerConfigs,
		})
		if err != nil {
			job.Error = fmt.Sprintf("load inventory: %s", domain.Redact(err.Error()))
			jobs = append(jobs, job)
			continue
		}
		inv.Host = h.Name
		if issues := app.Validate(inv); len(issues) > 0 {
			msgs := make([]string, 0, len(issues))
			for _, issue := range issues {
				msgs = append(msgs, issue.String())
			}
			job.Error = fmt.Sprintf("validate inventory: %s", domain.Redact(strings.Join(msgs, "; ")))
			jobs = append(jobs, job)
			continue
		}
		job.Inventory = inv
		if h.Snapshot != "" {
			job.Runner = &transport.FileRunner{Path: h.Snapshot}
		} else {
			bin := h.CollectorBin
			if bin == "" {
				bin = defaultCollectorBin
			}
			if h.Profile != "" {
				if err := transport.ValidateProfilePath(h.Profile); err != nil {
					job.Error = fmt.Sprintf("invalid profile: %s", err.Error())
					jobs = append(jobs, job)
					continue
				}
			}
			job.Runner = &transport.SSHRunner{
				Target:       h.SSH,
				CollectorBin: bin,
				ProfilePath:  h.Profile,
				Timeout:      hostTimeout,
			}
		}
		jobs = append(jobs, job)
	}

	ctx, cancel := context.WithTimeout(context.Background(), fleetTimeout)
	defer cancel()

	fr, err := app.CheckFleet(ctx, jobs, effConcurrency)
	if err != nil {
		logger.Error("fleet check failed", "err", domain.Redact(err.Error()))
		return exitError
	}

	switch format {
	case "json":
		if err := app.WriteJSON(stdout, fr); err != nil {
			logger.Error("encode fleet report json", "err", err)
			return exitError
		}
	case "prom":
		if _, err := io.WriteString(stdout, app.FormatFleetReportProm(fr)); err != nil {
			logger.Error("write fleet report prom", "err", err)
			return exitError
		}
	default:
		if _, err := io.WriteString(stdout, app.FormatFleetReportText(fr)); err != nil {
			logger.Error("write fleet report output", "err", err)
			return exitError
		}
	}

	if fr.ErrorHosts > 0 {
		return exitError
	}
	if fr.SyncStatus != domain.SyncSynced || fr.HealthStatus != domain.HealthHealthy {
		return exitDrift
	}
	return exitOK
}
