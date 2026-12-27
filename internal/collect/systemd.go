package collect

import (
	"context"
	"fmt"
	"strings"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

func collectSystemd(ctx context.Context, exec CommandExecutor, prof *Profile) (*domain.SystemdSnapshot, error) {
	failedOut, err := exec.Run(ctx, "/usr/bin/systemctl", "--failed", "--no-legend", "--plain", "--no-pager")
	if err != nil {
		return nil, fmt.Errorf("systemctl --failed: %w", err)
	}
	var failedUnits []string
	for _, rawLine := range strings.Split(string(failedOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "0 loaded units listed") {
			continue
		}
		fields := strings.Fields(line)
		unitName := fields[0]
		if !domain.IsValidFailedUnitName(unitName) {
			return nil, fmt.Errorf("unexpected failed unit entry from systemctl --failed: %q", domain.Redact(unitName))
		}
		failedUnits = append(failedUnits, unitName)
	}

	snap := &domain.SystemdSnapshot{
		FailedUnits: failedUnits,
		Units:       []domain.SystemdUnitActual{},
	}
	if len(prof.SystemdUnits) == 0 {
		return snap, nil
	}

	props := append([]string{"Id"}, domain.SystemdShowProperties...)
	args := make([]string, 0, 3+len(prof.SystemdUnits))
	args = append(args, "show", "--property="+strings.Join(props, ","), "--")
	for _, unit := range prof.SystemdUnits {
		if !domain.IsValidUnitName(unit) {
			return nil, fmt.Errorf("invalid systemd unit name %q", unit)
		}
		args = append(args, unit)
	}

	showOut, err := exec.Run(ctx, "/usr/bin/systemctl", args...)
	if err != nil {
		return nil, fmt.Errorf("systemctl show: %w", err)
	}
	snap.Units = domain.ParseSystemctlShow(string(showOut))
	for i := range snap.Units {
		if rawEnv, ok := snap.Units[i].Properties["Environment"]; ok && rawEnv != "" {
			snap.Units[i].Properties["Environment"] = domain.RedactSystemdEnvironment(rawEnv)
		}
		if rawOnFail, ok := snap.Units[i].Properties["OnFailure"]; ok && rawOnFail != "" {
			snap.Units[i].Properties["OnFailure"] = domain.Redact(rawOnFail)
		}
	}
	return snap, nil
}
