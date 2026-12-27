// Package domain holds pure fleet-drift types, policies, parsers, and comparators.
// It performs no subprocess execution, network I/O, or YAML parsing.
package domain

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// SchemaVersion is the JSON v1 snapshot and report schema version.
const SchemaVersion = 1

// Domain identifies one drift inspection domain.
type Domain string

const (
	DomainHostTopology  Domain = "host_topology"
	DomainSystemd       Domain = "systemd"
	DomainPkg           Domain = "pkg"
	DomainDocker        Domain = "docker"
	DomainPostgres      Domain = "postgres"
	DomainPgBouncer     Domain = "pgbouncer"
	DomainNginx         Domain = "nginx"
	DomainServerConfigs Domain = "server_configs"
	DomainCaddy         Domain = "caddy"
	DomainFiles         Domain = "files"
)

// AllDomains returns all supported domains in canonical order.
func AllDomains() []Domain {
	return []Domain{
		DomainHostTopology,
		DomainSystemd,
		DomainPkg,
		DomainDocker,
		DomainPostgres,
		DomainPgBouncer,
		DomainNginx,
		DomainServerConfigs,
		DomainCaddy,
		DomainFiles,
	}
}

// ParseDomain parses and validates a single domain name.
func ParseDomain(raw string) (Domain, error) {
	switch d := Domain(strings.TrimSpace(raw)); d {
	case DomainHostTopology, DomainSystemd, DomainPkg, DomainDocker, DomainPostgres, DomainPgBouncer, DomainNginx, DomainServerConfigs, DomainCaddy, DomainFiles:
		return d, nil
	default:
		return "", fmt.Errorf("unknown domain %q (valid: host_topology, systemd, pkg, docker, postgres, pgbouncer, nginx, server_configs, caddy, files)", raw)
	}
}

// ParseDomains parses "all" or a comma-separated list of domain names without duplicates.
func ParseDomains(raw string) ([]Domain, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "all" {
		return AllDomains(), nil
	}
	parts := strings.Split(trimmed, ",")
	seen := make(map[Domain]bool, len(parts))
	out := make([]Domain, 0, len(parts))
	for _, p := range parts {
		d, err := ParseDomain(p)
		if err != nil {
			return nil, err
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

// SyncStatus reflects whether observed host state matches declared inventory.
type SyncStatus string

const (
	SyncSynced    SyncStatus = "Synced"
	SyncOutOfSync SyncStatus = "OutOfSync"
	SyncUnknown   SyncStatus = "Unknown"
)

// HealthStatus reflects operational health independent of configuration sync.
type HealthStatus string

const (
	HealthHealthy  HealthStatus = "Healthy"
	HealthDegraded HealthStatus = "Degraded"
	HealthUnknown  HealthStatus = "Unknown"
)

// ResourceKey canonically identifies a drift-managed resource across domains.
type ResourceKey struct {
	Domain Domain `json:"domain"`
	Kind   string `json:"kind"`
	Name   string `json:"name"`
}

func (k ResourceKey) String() string {
	return fmt.Sprintf("%s/%s/%s", k.Domain, k.Kind, k.Name)
}

// Diff describes one mismatch between expected inventory and actual host state.
type Diff struct {
	Key      ResourceKey `json:"key"`
	Domain   Domain      `json:"domain"`
	Section  string      `json:"section"`
	Target   string      `json:"target"`
	Field    string      `json:"field"`
	Status   string      `json:"status"` // drifted, missing, unexpected, policy_violation, failed, unhealthy, reboot_required, expired_ignore
	Expected string      `json:"expected"`
	Actual   string      `json:"actual"`
}

// DomainResult summarizes drift comparison for one domain.
type DomainResult struct {
	Domain       Domain       `json:"domain"`
	SyncStatus   SyncStatus   `json:"sync_status"`
	HealthStatus HealthStatus `json:"health_status"`
	Matched      int          `json:"matched"`
	Drifted      int          `json:"drifted"`
	Missing      int          `json:"missing"`
	Ignored      int          `json:"ignored"`
	Diffs        []Diff       `json:"diffs"`
	IgnoredDiffs []Diff       `json:"ignored_diffs,omitempty"`
}

// HasDrift reports whether the domain has any active (non-ignored) differences.
func (r DomainResult) HasDrift() bool {
	return len(r.Diffs) > 0
}

func isDegradingStatus(status string) bool {
	switch status {
	case "failed", "unhealthy", "reboot_required", "expired_ignore":
		return true
	default:
		return false
	}
}

func isUnknownStatusDiff(d Diff) bool {
	return (d.Section == "snapshot" && d.Field == "snapshot" && d.Status == "missing") ||
		(d.Section == "collector" && d.Field == "collect" && d.Status == "failed")
}

// ComputeStatus sorts diffs and updates counters plus SyncStatus and HealthStatus.
func (r *DomainResult) ComputeStatus() {
	r.SortDiffs()
	r.Drifted = 0
	r.Missing = 0
	degraded := false
	unknown := false
	concreteDrift := false
	for _, d := range r.Diffs {
		if d.Status == "missing" {
			r.Missing++
		} else {
			r.Drifted++
		}
		if isUnknownStatusDiff(d) {
			unknown = true
		} else {
			concreteDrift = true
		}
		if isDegradingStatus(d.Status) {
			degraded = true
		}
	}
	r.Ignored = len(r.IgnoredDiffs)
	if concreteDrift {
		r.SyncStatus = SyncOutOfSync
	} else if unknown {
		r.SyncStatus = SyncUnknown
	} else {
		r.SyncStatus = SyncSynced
	}
	if degraded {
		r.HealthStatus = HealthDegraded
	} else if unknown {
		r.HealthStatus = HealthUnknown
	} else {
		r.HealthStatus = HealthHealthy
	}
}

// SortDiffs sorts active diffs deterministically for reproducible JSON and text output.
func (r *DomainResult) SortDiffs() {
	sortDiffSlice(r.Diffs)
	sortDiffSlice(r.IgnoredDiffs)
}

func sortDiffSlice(diffs []Diff) {
	slices.SortFunc(diffs, func(a, b Diff) int {
		if c := strings.Compare(string(a.Domain), string(b.Domain)); c != 0 {
			return c
		}
		if c := strings.Compare(a.Section, b.Section); c != 0 {
			return c
		}
		if c := strings.Compare(a.Target, b.Target); c != 0 {
			return c
		}
		if c := strings.Compare(a.Field, b.Field); c != 0 {
			return c
		}
		return strings.Compare(a.Status, b.Status)
	})
}

// Report is the JSON v1 output of `fleet-drift check`.
type Report struct {
	SchemaVersion int            `json:"schema_version"`
	Host          string         `json:"host,omitempty"`
	GeneratedAt   time.Time      `json:"generated_at"`
	SyncStatus    SyncStatus     `json:"sync_status"`
	HealthStatus  HealthStatus   `json:"health_status"`
	Domains       []DomainResult `json:"domains"`
	TotalMatched  int            `json:"total_matched"`
	TotalDrifted  int            `json:"total_drifted"`
	TotalMissing  int            `json:"total_missing"`
	TotalIgnored  int            `json:"total_ignored"`
	TotalDiffs    int            `json:"total_diffs"`
}

// HasDrift reports whether any domain in the report has active drift.
func (r Report) HasDrift() bool {
	return r.TotalDiffs > 0
}

// ComputeTotals recomputes summary counters and two-axis statuses across all domain results.
func (r *Report) ComputeTotals() {
	r.TotalMatched = 0
	r.TotalDrifted = 0
	r.TotalMissing = 0
	r.TotalIgnored = 0
	r.TotalDiffs = 0
	degraded := false
	unknown := false
	anyConcreteDrift := false
	for i := range r.Domains {
		r.Domains[i].ComputeStatus()
		r.TotalMatched += r.Domains[i].Matched
		r.TotalDrifted += r.Domains[i].Drifted
		r.TotalMissing += r.Domains[i].Missing
		r.TotalIgnored += r.Domains[i].Ignored
		r.TotalDiffs += len(r.Domains[i].Diffs)
		if r.Domains[i].HealthStatus == HealthDegraded {
			degraded = true
		}
		if r.Domains[i].SyncStatus == SyncUnknown || r.Domains[i].HealthStatus == HealthUnknown {
			unknown = true
		}
		if r.Domains[i].SyncStatus == SyncOutOfSync {
			anyConcreteDrift = true
		}
		for _, d := range r.Domains[i].Diffs {
			if !isUnknownStatusDiff(d) {
				anyConcreteDrift = true
				break
			}
		}
	}
	if anyConcreteDrift {
		r.SyncStatus = SyncOutOfSync
	} else if unknown {
		r.SyncStatus = SyncUnknown
	} else {
		r.SyncStatus = SyncSynced
	}
	if degraded {
		r.HealthStatus = HealthDegraded
	} else if unknown {
		r.HealthStatus = HealthUnknown
	} else {
		r.HealthStatus = HealthHealthy
	}
}

// Snapshot is the JSON v1 read-only host state emitted by `fleet-drift collect`.
type Snapshot struct {
	SchemaVersion int                    `json:"schema_version"`
	Host          string                 `json:"host,omitempty"`
	CollectedAt   time.Time              `json:"collected_at"`
	Domains       []Domain               `json:"domains"`
	HostTopology  *HostTopologySnapshot  `json:"host_topology,omitempty"`
	Systemd       *SystemdSnapshot       `json:"systemd,omitempty"`
	Pkg           *PkgSnapshot           `json:"pkg,omitempty"`
	Docker        *DockerSnapshot        `json:"docker,omitempty"`
	Postgres      *PostgresSnapshot      `json:"postgres,omitempty"`
	PgBouncer     *PgBouncerSnapshot     `json:"pgbouncer,omitempty"`
	Nginx         *NginxSnapshot         `json:"nginx,omitempty"`
	ServerConfigs *ServerConfigsSnapshot `json:"server_configs,omitempty"`
	Caddy         *CaddySnapshot         `json:"caddy,omitempty"`
	Files         *FilesSnapshot         `json:"files,omitempty"`
	DomainErrors  map[Domain]string      `json:"domain_errors,omitempty"`
}

// ValidationIssue describes one declarative policy or schema violation.
type ValidationIssue struct {
	Domain  Domain `json:"domain"`
	Target  string `json:"target"`
	Message string `json:"message"`
}

func (v ValidationIssue) String() string {
	return fmt.Sprintf("[%s] %s: %s", v.Domain, v.Target, v.Message)
}

// TargetInventory holds the parsed declarative target state across all supported domains.
type TargetInventory struct {
	Host          string
	HostTopology  *HostTopologyTarget
	Systemd       *SystemdTarget
	Pkg           *PkgTarget
	Docker        *DockerTarget
	Postgres      *PostgresTarget
	PgBouncer     *PgBouncerTarget
	Nginx         *NginxTarget
	ServerConfigs *ServerConfigsTarget
	Caddy         *CaddyTarget
	Files         *FilesTarget
	Ignores       []IgnoreRule
}

func addDiff(res *DomainResult, section, target, field, status, expected, actual string) {
	res.Diffs = append(res.Diffs, Diff{
		Key:      ResourceKey{Domain: res.Domain, Kind: section, Name: target},
		Domain:   res.Domain,
		Section:  section,
		Target:   target,
		Field:    field,
		Status:   status,
		Expected: Redact(expected),
		Actual:   Redact(actual),
	})
	switch status {
	case "missing":
		res.Missing++
	default:
		res.Drifted++
	}
}
