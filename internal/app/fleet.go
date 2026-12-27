package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
	"github.com/exist-ty/fleet-drift/internal/transport"
)

const (
	defaultFleetConcurrency = 4
	maxFleetConcurrency     = 32
)

// FleetHostJob describes one host check executed inside CheckFleet.
// Set Error to record a pre-check load or validation failure without aborting sibling hosts.
type FleetHostJob struct {
	Host      string
	Inventory *domain.TargetInventory
	Runner    transport.Runner
	Domains   []domain.Domain
	Timeout   time.Duration
	Error     string
}

// CheckFleet executes drift checks across multiple hosts with bounded concurrency
// (strictly one Runner.Collect call per host). Per-host operational errors populate
// HostReport.Error without cancelling sibling hosts. When the fleet context deadline
// expires, completed host results are preserved in a partial FleetReport while
// unfinished hosts record SyncUnknown/HealthUnknown and a redacted error.
func CheckFleet(ctx context.Context, jobs []FleetHostJob, concurrency int) (*domain.FleetReport, error) {
	if err := ctx.Err(); err != nil && errors.Is(err, context.Canceled) {
		return nil, err
	}
	if concurrency == 0 {
		concurrency = defaultFleetConcurrency
	}
	if concurrency < 0 || concurrency > maxFleetConcurrency {
		return nil, fmt.Errorf("fleet concurrency must be in 1..%d, got %d", maxFleetConcurrency, concurrency)
	}

	hostReports := make([]domain.HostReport, len(jobs))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	for i, job := range jobs {
		idx, j := i, job
		wg.Add(1)
		go func() {
			defer wg.Done()
			hr := domain.HostReport{Host: j.Host}

			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				hr.Error = domain.Redact(ctx.Err().Error())
				hr.SyncStatus = domain.SyncUnknown
				hr.HealthStatus = domain.HealthUnknown
				hostReports[idx] = hr
				return
			}
			defer func() { <-sem }()

			if err := ctx.Err(); err != nil {
				hr.Error = domain.Redact(err.Error())
				hr.SyncStatus = domain.SyncUnknown
				hr.HealthStatus = domain.HealthUnknown
				hostReports[idx] = hr
				return
			}
			if j.Error != "" {
				hr.Error = domain.Redact(j.Error)
				hostReports[idx] = hr
				return
			}
			if j.Inventory == nil {
				hr.Error = "target inventory is required"
				hostReports[idx] = hr
				return
			}
			if j.Runner == nil {
				hr.Error = "snapshot runner is required"
				hostReports[idx] = hr
				return
			}
			runCtx := ctx
			var cancel context.CancelFunc
			if j.Timeout > 0 {
				runCtx, cancel = context.WithTimeout(ctx, j.Timeout)
				defer cancel()
			}
			report, err := Check(runCtx, j.Inventory, j.Runner, j.Domains)
			if err != nil {
				hr.Error = domain.Redact(err.Error())
				if ctx.Err() != nil {
					hr.SyncStatus = domain.SyncUnknown
					hr.HealthStatus = domain.HealthUnknown
				}
				hostReports[idx] = hr
				return
			}
			if report.Host == "" {
				report.Host = j.Host
			}
			hr.Report = report
			hostReports[idx] = hr
		}()
	}
	wg.Wait()

	fr := &domain.FleetReport{
		SchemaVersion: domain.SchemaVersion,
		GeneratedAt:   time.Now().UTC(),
		Hosts:         hostReports,
	}
	fr.ComputeTotals()
	return fr, nil
}

// FormatFleetReportText renders a concise human-readable multi-host fleet report.
func FormatFleetReportText(fr *domain.FleetReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "fleet-drift fleet sync=%s health=%s hosts=%d synced=%d out_of_sync=%d unknown=%d degraded=%d errors=%d total_diffs=%d ignored=%d\n",
		fr.SyncStatus, fr.HealthStatus, fr.TotalHosts, fr.SyncedHosts, fr.OutOfSyncHosts, fr.UnknownHosts, fr.DegradedHosts, fr.ErrorHosts, fr.TotalDiffs, fr.TotalIgnored)
	for _, h := range fr.Hosts {
		if h.Error != "" {
			fmt.Fprintf(&b, "host=%s sync=%s health=%s error=%q\n", h.Host, h.SyncStatus, h.HealthStatus, domain.Redact(h.Error))
			continue
		}
		if h.Report == nil {
			fmt.Fprintf(&b, "host=%s sync=%s health=%s report=<missing>\n", h.Host, h.SyncStatus, h.HealthStatus)
			continue
		}
		b.WriteString(FormatReportText(h.Report))
	}
	return b.String()
}
