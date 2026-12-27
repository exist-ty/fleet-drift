// Package app orchestrates validate, collect, and check commands.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/exist-ty/fleet-drift/internal/domain"
	"github.com/exist-ty/fleet-drift/internal/transport"
)

const maxConcurrentDomains = 10

// Validate runs all declarative policy checks across the loaded TargetInventory.
func Validate(inv *domain.TargetInventory) []domain.ValidationIssue {
	var issues []domain.ValidationIssue
	if inv == nil {
		return []domain.ValidationIssue{{
			Domain:  domain.DomainHostTopology,
			Target:  "inventory",
			Message: "target inventory is nil",
		}}
	}
	issues = append(issues, domain.ValidateHostTopology(inv.HostTopology)...)
	issues = append(issues, domain.ValidateSystemd(inv.Systemd)...)
	issues = append(issues, domain.ValidatePkg(inv.Pkg)...)
	issues = append(issues, domain.ValidateDocker(inv.Docker)...)
	issues = append(issues, domain.ValidatePostgres(inv.Postgres)...)
	issues = append(issues, domain.ValidatePgBouncer(inv.PgBouncer)...)
	issues = append(issues, domain.ValidateNginx(inv.Nginx)...)
	issues = append(issues, domain.ValidateServerConfigs(inv.ServerConfigs)...)
	issues = append(issues, domain.ValidateCaddy(inv.Caddy)...)
	issues = append(issues, domain.ValidateFiles(inv.Files)...)
	issues = append(issues, domain.ValidateIgnoreRules(inv.Ignores)...)
	return issues
}

// Check collects a live/file snapshot using runner and compares requested domains concurrently.
func Check(ctx context.Context, inv *domain.TargetInventory, runner transport.Runner, domains []domain.Domain) (*domain.Report, error) {
	if inv == nil {
		return nil, fmt.Errorf("target inventory is required")
	}
	if runner == nil {
		return nil, fmt.Errorf("snapshot runner is required")
	}
	if len(domains) == 0 {
		domains = domain.AllDomains()
	} else {
		seen := make(map[domain.Domain]bool, len(domains))
		unique := make([]domain.Domain, 0, len(domains))
		for _, d := range domains {
			if !seen[d] {
				seen[d] = true
				unique = append(unique, d)
			}
		}
		domains = unique
	}

	snap, err := runner.Collect(ctx, domains)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	results := make([]domain.DomainResult, len(domains))
	g, gCtx := errgroup.WithContext(ctx)
	g.SetLimit(maxConcurrentDomains)

	for i, d := range domains {
		idx, dom := i, d
		g.Go(func() error {
			if err := gCtx.Err(); err != nil {
				return err
			}
			var res domain.DomainResult
			if errMsg := snap.DomainErrors[dom]; errMsg != "" {
				res = domain.DomainResult{
					Domain:       dom,
					SyncStatus:   domain.SyncUnknown,
					HealthStatus: domain.HealthDegraded,
					Diffs: []domain.Diff{{
						Key:      domain.ResourceKey{Domain: dom, Kind: "collector", Name: string(dom)},
						Domain:   dom,
						Section:  "collector",
						Target:   string(dom),
						Field:    "collect",
						Status:   "failed",
						Expected: "ok",
						Actual:   domain.Redact(errMsg),
					}},
				}
			} else {
				switch dom {
				case domain.DomainHostTopology:
					res = domain.CompareHostTopology(inv.HostTopology, snap.HostTopology)
				case domain.DomainSystemd:
					res = domain.CompareSystemd(inv.Systemd, snap.Systemd)
				case domain.DomainPkg:
					res = domain.ComparePkg(inv.Pkg, snap.Pkg)
				case domain.DomainDocker:
					res = domain.CompareDocker(inv.Docker, snap.Docker)
				case domain.DomainPostgres:
					res = domain.ComparePostgres(inv.Postgres, snap.Postgres)
				case domain.DomainPgBouncer:
					res = domain.ComparePgBouncer(inv.PgBouncer, snap.PgBouncer)
				case domain.DomainNginx:
					res = domain.CompareNginx(inv.Nginx, snap.Nginx)
				case domain.DomainServerConfigs:
					res = domain.CompareServerConfigs(inv.ServerConfigs, snap.ServerConfigs)
				case domain.DomainCaddy:
					res = domain.CompareCaddy(inv.Caddy, snap.Caddy)
				case domain.DomainFiles:
					res = domain.CompareFiles(inv.Files, snap.Files)
				default:
					return fmt.Errorf("unsupported domain %q", dom)
				}
			}
			domain.ApplyIgnores(now, inv.Ignores, &res)
			results[idx] = res
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Also surface expired ignore rules targeting domains not included in this check invocation.
	requested := make(map[domain.Domain]bool, len(domains))
	for _, d := range domains {
		requested[d] = true
	}
	extraByDomain := make(map[domain.Domain][]domain.IgnoreRule)
	for _, r := range inv.Ignores {
		if dom, ok := domain.IgnoreRuleDomain(r.Key); ok && !requested[dom] {
			extraByDomain[dom] = append(extraByDomain[dom], r)
		}
	}
	for _, dom := range domain.AllDomains() {
		rules := extraByDomain[dom]
		if len(rules) == 0 {
			continue
		}
		extraRes := domain.DomainResult{Domain: dom, Diffs: []domain.Diff{}}
		domain.ApplyIgnores(now, rules, &extraRes)
		if len(extraRes.Diffs) > 0 {
			results = append(results, extraRes)
		}
	}

	host := inv.Host
	if host == "" {
		host = snap.Host
	}
	report := &domain.Report{
		SchemaVersion: domain.SchemaVersion,
		Host:          host,
		GeneratedAt:   time.Now().UTC(),
		Domains:       results,
	}
	report.ComputeTotals()
	return report, nil
}

// WriteJSON encodes v as deterministic indented JSON to w.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// FormatReportText renders a concise human-readable report.
func FormatReportText(r *domain.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "fleet-drift report host=%s sync=%s health=%s matched=%d drifted=%d missing=%d ignored=%d total_diffs=%d\n",
		r.Host, r.SyncStatus, r.HealthStatus, r.TotalMatched, r.TotalDrifted, r.TotalMissing, r.TotalIgnored, r.TotalDiffs)
	for _, dr := range r.Domains {
		fmt.Fprintf(&b, "  domain=%s sync=%s health=%s matched=%d drifted=%d missing=%d ignored=%d\n",
			dr.Domain, dr.SyncStatus, dr.HealthStatus, dr.Matched, dr.Drifted, dr.Missing, dr.Ignored)
		for _, diff := range dr.Diffs {
			fmt.Fprintf(&b, "    [%s] %s.%s expected=%q actual=%q\n",
				diff.Status, diff.Key.String(), diff.Field, diff.Expected, diff.Actual)
		}
		for _, diff := range dr.IgnoredDiffs {
			fmt.Fprintf(&b, "    [ignored:%s] %s.%s expected=%q actual=%q\n",
				diff.Status, diff.Key.String(), diff.Field, diff.Expected, diff.Actual)
		}
	}
	return b.String()
}
