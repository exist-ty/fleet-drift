package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type staticRunner struct {
	snap *domain.Snapshot
}

func (s *staticRunner) Collect(_ context.Context, _ []domain.Domain) (*domain.Snapshot, error) {
	return s.snap, nil
}

func TestCheckConcurrentAllDomainsAndRedacts(t *testing.T) {
	inv := &domain.TargetInventory{
		Host: "test-host",
		Pkg: &domain.PkgTarget{
			Packages: []domain.DeclaredPackage{{Name: "pgbouncer", Version: "1.26.2"}},
		},
		Systemd: &domain.SystemdTarget{},
		Docker:  &domain.DockerTarget{},
	}
	snap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       domain.AllDomains(),
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{
				Name:    "pgbouncer",
				Version: "postgres://user:LeakMe999@db/main",
				Status:  "install ok installed",
			}},
		},
		Systemd: &domain.SystemdSnapshot{},
		Docker:  &domain.DockerSnapshot{},
	}

	report, err := Check(context.Background(), inv, &staticRunner{snap: snap}, domain.AllDomains())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !report.HasDrift() || report.TotalDiffs != 1 {
		t.Fatalf("expected 1 diff, got %+v", report)
	}
	text := FormatReportText(report)
	if strings.Contains(text, "LeakMe999") {
		t.Fatalf("report leaked secret: %s", text)
	}

	// B-3: expired ignore rule targeting systemd must surface even when checking only --domain pkg.
	invSingle := &domain.TargetInventory{
		Host: "test-host",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "pgbouncer", Version: "1.26.2"}}},
		Ignores: []domain.IgnoreRule{
			{Key: "systemd/units/old.service", Reason: "expired", Expires: "2020-01-01"},
		},
	}
	snapClean := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "pgbouncer", Version: "1.26.2", Status: "install ok installed"}},
		},
	}
	singleReport, err := Check(context.Background(), invSingle, &staticRunner{snap: snapClean}, []domain.Domain{domain.DomainPkg})
	if err != nil {
		t.Fatalf("Check single domain: %v", err)
	}
	if singleReport.HealthStatus != domain.HealthDegraded || !singleReport.HasDrift() {
		t.Fatalf("expected expired cross-domain ignore to degrade report, got %+v", singleReport)
	}
}

func TestCheckDeduplicatesRepeatedDomainsForProm(t *testing.T) {
	inv := &domain.TargetInventory{
		Host: "dup-host",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "curl", Version: "8.0"}}},
	}
	snap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "curl", Version: "8.0", Status: "install ok installed"}},
		},
	}

	report, err := Check(context.Background(), inv, &staticRunner{snap: snap}, []domain.Domain{
		domain.DomainPkg,
		domain.DomainPkg,
		domain.DomainPkg,
	})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if len(report.Domains) != 1 || report.Domains[0].Domain != domain.DomainPkg {
		t.Fatalf("expected exactly 1 deduplicated pkg result, got %+v", report.Domains)
	}
	prom := FormatReportProm(report)
	if got := strings.Count(prom, `fleet_drift_sync_status{host="dup-host",domain="pkg"}`); got != 1 {
		t.Fatalf("expected exactly 1 prometheus series for {dup-host,pkg}, got %d:\n%s", got, prom)
	}
}

func TestCheckDomainErrorsPartialIsolation(t *testing.T) {
	inv := &domain.TargetInventory{
		Host: "partial-host",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "curl", Version: "8.0"}}},
	}
	snap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg, domain.DomainDocker},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "curl", Version: "8.0", Status: "install ok installed"}},
		},
		DomainErrors: map[domain.Domain]string{
			domain.DomainDocker: "docker unavailable postgres://u:SecretDomPass@db/main",
		},
	}

	report, err := Check(context.Background(), inv, &staticRunner{snap: snap}, []domain.Domain{domain.DomainPkg, domain.DomainDocker})
	if err != nil {
		t.Fatalf("Check with DomainErrors failed: %v", err)
	}
	if report.SyncStatus != domain.SyncUnknown || report.HealthStatus != domain.HealthDegraded {
		t.Fatalf("expected report Unknown/Degraded, got %s/%s", report.SyncStatus, report.HealthStatus)
	}
	var sawPkg, sawDocker bool
	for _, dr := range report.Domains {
		switch dr.Domain {
		case domain.DomainPkg:
			sawPkg = true
			if dr.SyncStatus != domain.SyncSynced || dr.HealthStatus != domain.HealthHealthy {
				t.Fatalf("expected sibling pkg Synced/Healthy, got %+v", dr)
			}
		case domain.DomainDocker:
			sawDocker = true
			if dr.SyncStatus != domain.SyncUnknown || dr.HealthStatus != domain.HealthDegraded {
				t.Fatalf("expected failed docker Unknown/Degraded, got %+v", dr)
			}
			if len(dr.Diffs) != 1 || dr.Diffs[0].Section != "collector" || dr.Diffs[0].Field != "collect" || dr.Diffs[0].Status != "failed" {
				t.Fatalf("unexpected docker collector diff: %+v", dr.Diffs)
			}
			if strings.Contains(dr.Diffs[0].Actual, "SecretDomPass") {
				t.Fatalf("collector diff leaked secret: %s", dr.Diffs[0].Actual)
			}
		}
	}
	if !sawPkg || !sawDocker {
		t.Fatalf("expected both pkg and docker in report, got %+v", report.Domains)
	}
}

type blockingRunner struct {
	ready chan struct{}
}

func (b *blockingRunner) Collect(ctx context.Context, _ []domain.Domain) (*domain.Snapshot, error) {
	select {
	case <-b.ready:
	default:
		close(b.ready)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestCheckFleetPartialReportOnDeadline(t *testing.T) {
	cleanInv := &domain.TargetInventory{
		Host: "fast-01",
		Pkg:  &domain.PkgTarget{Packages: []domain.DeclaredPackage{{Name: "curl", Version: "8.0"}}},
	}
	cleanSnap := &domain.Snapshot{
		SchemaVersion: domain.SchemaVersion,
		Domains:       []domain.Domain{domain.DomainPkg},
		Pkg: &domain.PkgSnapshot{
			Packages: []domain.PkgActualPackage{{Name: "curl", Version: "8.0", Status: "install ok installed"}},
		},
	}
	slowInv := &domain.TargetInventory{Host: "slow-01"}

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	jobs := []FleetHostJob{
		{Host: "fast-01", Inventory: cleanInv, Runner: &staticRunner{snap: cleanSnap}, Domains: []domain.Domain{domain.DomainPkg}},
		{Host: "slow-01", Inventory: slowInv, Runner: &blockingRunner{ready: make(chan struct{})}, Domains: []domain.Domain{domain.DomainPkg}},
	}

	fr, err := CheckFleet(ctx, jobs, 2)
	if err != nil {
		t.Fatalf("expected partial FleetReport on deadline, got error: %v", err)
	}
	if fr.TotalHosts != 2 || fr.SyncedHosts != 1 || fr.ErrorHosts != 1 {
		t.Fatalf("unexpected partial fleet counters: %+v", fr)
	}
	if fr.Hosts[0].Host != "fast-01" || fr.Hosts[0].SyncStatus != domain.SyncSynced || fr.Hosts[0].HealthStatus != domain.HealthHealthy {
		t.Fatalf("expected fast-01 Synced/Healthy, got %+v", fr.Hosts[0])
	}
	if fr.Hosts[1].Host != "slow-01" || fr.Hosts[1].Error == "" || fr.Hosts[1].SyncStatus != domain.SyncUnknown || fr.Hosts[1].HealthStatus != domain.HealthUnknown {
		t.Fatalf("expected slow-01 error with Unknown/Unknown, got %+v", fr.Hosts[1])
	}
}
