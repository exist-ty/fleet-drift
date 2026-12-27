package app

import (
	"context"
	"strings"
	"testing"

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
