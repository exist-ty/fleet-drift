package domain

import (
	"slices"
	"strings"
	"time"
)

// HostReport holds the aggregated drift result or operational error for a single host.
type HostReport struct {
	Host         string       `json:"host"`
	Report       *Report      `json:"report,omitempty"`
	Error        string       `json:"error,omitempty"`
	SyncStatus   SyncStatus   `json:"sync_status"`
	HealthStatus HealthStatus `json:"health_status"`
}

// FleetReport aggregates drift checks across multiple hosts in deterministic host order.
type FleetReport struct {
	SchemaVersion  int          `json:"schema_version"`
	GeneratedAt    time.Time    `json:"generated_at"`
	SyncStatus     SyncStatus   `json:"sync_status"`
	HealthStatus   HealthStatus `json:"health_status"`
	Hosts          []HostReport `json:"hosts"`
	TotalHosts     int          `json:"total_hosts"`
	SyncedHosts    int          `json:"synced_hosts"`
	OutOfSyncHosts int          `json:"out_of_sync_hosts"`
	UnknownHosts   int          `json:"unknown_hosts"`
	DegradedHosts  int          `json:"degraded_hosts"`
	ErrorHosts     int          `json:"error_hosts"`
	TotalDiffs     int          `json:"total_diffs"`
	TotalIgnored   int          `json:"total_ignored"`
}

// ComputeTotals sorts Hosts deterministically by Host name and recomputes all counters
// and overall two-axis statuses.
func (fr *FleetReport) ComputeTotals() {
	slices.SortFunc(fr.Hosts, func(a, b HostReport) int {
		return strings.Compare(a.Host, b.Host)
	})
	fr.TotalHosts = len(fr.Hosts)
	fr.SyncedHosts = 0
	fr.OutOfSyncHosts = 0
	fr.UnknownHosts = 0
	fr.DegradedHosts = 0
	fr.ErrorHosts = 0
	fr.TotalDiffs = 0
	fr.TotalIgnored = 0

	if len(fr.Hosts) == 0 {
		fr.SyncStatus = SyncUnknown
		fr.HealthStatus = HealthUnknown
		return
	}

	anyOutOfSync := false
	anyUnknown := false
	anyDegraded := false

	for i := range fr.Hosts {
		h := &fr.Hosts[i]
		if h.Error != "" {
			h.Error = Redact(h.Error)
			h.SyncStatus = SyncUnknown
			if h.HealthStatus == "" {
				h.HealthStatus = HealthDegraded
			}
			fr.ErrorHosts++
			anyUnknown = true
			if h.HealthStatus == HealthDegraded {
				anyDegraded = true
			}
			continue
		}
		if h.Report == nil {
			h.SyncStatus = SyncUnknown
			h.HealthStatus = HealthUnknown
			fr.UnknownHosts++
			anyUnknown = true
			continue
		}
		h.Report.ComputeTotals()
		h.SyncStatus = h.Report.SyncStatus
		h.HealthStatus = h.Report.HealthStatus
		fr.TotalDiffs += h.Report.TotalDiffs
		fr.TotalIgnored += h.Report.TotalIgnored

		switch h.SyncStatus {
		case SyncSynced:
			fr.SyncedHosts++
		case SyncOutOfSync:
			fr.OutOfSyncHosts++
			anyOutOfSync = true
		default:
			fr.UnknownHosts++
			anyUnknown = true
		}
		switch h.HealthStatus {
		case HealthDegraded:
			fr.DegradedHosts++
			anyDegraded = true
		case HealthUnknown:
			anyUnknown = true
		}
	}

	if anyOutOfSync {
		fr.SyncStatus = SyncOutOfSync
	} else if anyUnknown || fr.ErrorHosts > 0 {
		fr.SyncStatus = SyncUnknown
	} else {
		fr.SyncStatus = SyncSynced
	}

	if anyDegraded || fr.ErrorHosts > 0 {
		fr.HealthStatus = HealthDegraded
	} else if anyUnknown {
		fr.HealthStatus = HealthUnknown
	} else {
		fr.HealthStatus = HealthHealthy
	}
}
