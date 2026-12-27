package domain

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSystemdWaveBValidationAndCompare(t *testing.T) {
	niceZero := 0
	niceNeg := -5
	niceBadLow := -21
	niceBadHigh := 20
	persTrue := true

	// Sensitive Environment key and secret literal must be rejected by ValidateSystemd.
	badTarget := &SystemdTarget{
		Slices: []SystemdSlice{
			{Name: "app.slice", MemoryLow: "not-a-size"},
		},
		Units: []SystemdUnit{
			{Name: "svc-env.service", Environment: map[string]string{"API_KEY": "plain", "LOG_LEVEL": "info"}},
			{Name: "svc-secret.service", Environment: map[string]string{"APP_NOTE": "token=SuperSecretValue123"}},
			{Name: "svc-nice-low.service", Nice: &niceBadLow},
			{Name: "svc-nice-high.service", Nice: &niceBadHigh},
			{Name: "svc-delay.timer", RandomizedDelaySec: "bad-dur"},
			{Name: "svc-boot.timer", OnBootSec: "nope"},
			{Name: "svc-active.timer", OnUnitActiveSec: "nope"},
		},
	}
	issues := ValidateSystemd(badTarget)
	if len(issues) != 8 {
		t.Fatalf("expected 8 validation issues, got %d: %+v", len(issues), issues)
	}

	// Valid slices, services, and timers matching live systemd output formats.
	target := &SystemdTarget{
		Slices: []SystemdSlice{
			{Name: "apps.slice", CPUWeight: 400, IOWeight: 400, MemoryLow: "0", MemoryHigh: "infinity", MemoryMax: "infinity"},
		},
		Units: []SystemdUnit{
			{
				Name:           "prune.service",
				LoadState:      "loaded",
				UnitFileState:  "static",
				OnFailure:      "ops-unit-failed@prune.service",
				Nice:           &niceZero,
				StateDirectory: "prune",
				Environment:    map[string]string{"LOG_LEVEL": "info", "MODE": "batch"},
			},
			{
				Name:           "worker.service",
				Nice:           &niceNeg,
				StateDirectory: "worker",
			},
			{
				Name:               "prune.timer",
				LoadState:          "loaded",
				UnitFileState:      "enabled",
				OnCalendar:         "*-*-* 03:40:00",
				Persistent:         &persTrue,
				RandomizedDelaySec: "900s", // matches 15min
				OnBootSec:          "5min",
				OnUnitActiveSec:    "1h",
			},
		},
	}
	if got := ValidateSystemd(target); len(got) != 0 {
		t.Fatalf("unexpected validation issues: %+v", got)
	}

	cleanSnap := &SystemdSnapshot{
		Units: []SystemdUnitActual{
			{
				Name: "apps.slice",
				Properties: map[string]string{
					"LoadState":  "loaded",
					"CPUWeight":  "400",
					"IOWeight":   "400",
					"MemoryLow":  "0",
					"MemoryHigh": "infinity",
					"MemoryMax":  "infinity",
				},
			},
			{
				Name: "prune.service",
				Properties: map[string]string{
					"LoadState":      "loaded",
					"UnitFileState":  "static",
					"OnFailure":      "ops-unit-failed@prune.service",
					"Nice":           "0",
					"StateDirectory": "prune",
					"Environment":    `LOG_LEVEL=info MODE="batch"`,
				},
			},
			{
				Name: "worker.service",
				Properties: map[string]string{
					"LoadState":      "loaded",
					"Nice":           "-5",
					"StateDirectory": "worker",
				},
			},
			{
				Name: "prune.timer",
				Properties: map[string]string{
					"LoadState":           "loaded",
					"UnitFileState":       "enabled",
					"TimersCalendar":      "{ OnCalendar=*-*-* 03:40:00 ; next_elapse=Mon 2026-12-28 03:40:00 MSK }",
					"Persistent":          "yes",
					"RandomizedDelayUSec": "15min",
					"TimersMonotonic":     "{ OnBootUSec=5min ; next_elapse=n/a } { OnUnitActiveUSec=1h ; next_elapse=Mon 2026-12-28 04:00:00 MSK }",
				},
			},
		},
	}
	cleanRes := CompareSystemd(target, cleanSnap)
	if len(cleanRes.Diffs) != 0 || cleanRes.SyncStatus != SyncSynced {
		t.Fatalf("expected clean systemd result, got status=%s diffs=%+v", cleanRes.SyncStatus, cleanRes.Diffs)
	}

	// Red case: drifted MemoryLow, Nice, UnitFileState, OnFailure, Environment, OnCalendar, Persistent, RandomizedDelayUSec, OnBootSec, OnUnitActiveSec.
	driftedSnap := &SystemdSnapshot{
		Units: []SystemdUnitActual{
			{
				Name: "apps.slice",
				Properties: map[string]string{
					"LoadState":  "loaded",
					"CPUWeight":  "400",
					"IOWeight":   "400",
					"MemoryLow":  "256M",
					"MemoryHigh": "infinity",
					"MemoryMax":  "infinity",
				},
			},
			{
				Name: "prune.service",
				Properties: map[string]string{
					"LoadState":      "loaded",
					"UnitFileState":  "disabled",
					"OnFailure":      "",
					"Nice":           "15",
					"StateDirectory": "other",
					"Environment":    "LOG_LEVEL=debug",
				},
			},
			{
				Name: "worker.service",
				Properties: map[string]string{
					"LoadState":      "loaded",
					"Nice":           "-5",
					"StateDirectory": "worker",
				},
			},
			{
				Name: "prune.timer",
				Properties: map[string]string{
					"LoadState":           "loaded",
					"UnitFileState":       "disabled",
					"TimersCalendar":      "{ OnCalendar=*-*-* 04:00:00 ; next_elapse=Mon 2026-12-28 04:00:00 MSK }",
					"Persistent":          "no",
					"RandomizedDelayUSec": "5min",
					"TimersMonotonic":     "{ OnBootUSec=1min ; next_elapse=n/a } { OnUnitActiveUSec=2h ; next_elapse=n/a }",
				},
			},
		},
	}
	driftedRes := CompareSystemd(target, driftedSnap)
	if len(driftedRes.Diffs) != 13 {
		t.Fatalf("expected 13 drifted systemd diffs, got %d: %+v", len(driftedRes.Diffs), driftedRes.Diffs)
	}
	if red := RedactSystemdEnvironment(`FOO=bar API_KEY=supersecret PASSWORD='p w' NOTE="x token=abc123"`); strings.Contains(red, "supersecret") || strings.Contains(red, "p w") || strings.Contains(red, "abc123") || !strings.Contains(red, "FOO=bar") || !strings.Contains(red, "API_KEY=<REDACTED>") {
		t.Fatalf("unexpected RedactSystemdEnvironment output: %q", red)
	}
	if got := ParseSystemdTimersCalendar("{ OnCalendar=*-*-* 03:40:00 ; next_elapse=Mon 2026-12-28 03:40:00 MSK }"); !slices.Equal(got, []string{"*-*-* 03:40:00"}) {
		t.Fatalf("unexpected ParseSystemdTimersCalendar output: %v", got)
	}
}

func TestDockerWaveBFieldsAndSandboxInvariants(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

	bad := &DockerTarget{
		Containers: []DockerContainerTarget{
			{Name: "neg-min", Image: "busybox:latest", MinMemoryBytes: -1},
		},
		SandboxInvariants: &DockerSandboxInvariants{
			ExitedRollbackRetainUntil: "2026/12/31",
		},
	}
	if issues := ValidateDocker(bad); len(issues) != 2 {
		t.Fatalf("expected 2 validation issues, got %d: %+v", len(issues), issues)
	}

	target := &DockerTarget{
		Containers: []DockerContainerTarget{
			{
				Name:                 "api",
				ImagePrefix:          "ghcr.io/example/api:",
				MinMemoryBytes:       256 << 20,
				HealthcheckSubstring: "/healthz",
			},
		},
		SandboxInvariants: &DockerSandboxInvariants{
			RequireMemoryLimitOnRunning:      true,
			UncappedRunningAllowlist:         []string{"allowed-uncapped"},
			ExpectedExitedRollbackContainers: []string{"api-rollback"},
			ExitedRollbackRetainUntil:        "2026-12-30",
		},
	}
	if issues := ValidateDocker(target); len(issues) != 0 {
		t.Fatalf("unexpected docker validation issues: %+v", issues)
	}

	cleanSnap := &DockerSnapshot{
		Containers: []DockerContainerActual{
			{ID: "1", Name: "api", Image: "ghcr.io/example/api:1.2.3", State: "running", MemoryBytes: 512 << 20, HealthcheckTest: "CMD curl -f http://localhost/healthz"},
			{ID: "2", Name: "allowed-uncapped", Image: "busybox:latest", State: "running", MemoryBytes: 0},
			{ID: "3", Name: "api-rollback", Image: "ghcr.io/example/api:1.2.2", State: "exited", MemoryBytes: 512 << 20},
		},
	}
	if res := CompareDockerAt(target, cleanSnap, now); len(res.Diffs) != 0 || res.SyncStatus != SyncSynced {
		t.Fatalf("expected clean docker wave B result, got %s %+v", res.SyncStatus, res.Diffs)
	}

	// Red case: wrong image prefix, below min memory, missing healthcheck substring,
	// uncapped running container not allowlisted, unexpected exited container, and expired retain_until.
	badSnap := &DockerSnapshot{
		Containers: []DockerContainerActual{
			{ID: "1", Name: "api", Image: "docker.io/other/api:1.2.3", State: "running", MemoryBytes: 128 << 20, HealthcheckTest: "CMD true"},
			{ID: "2", Name: "rogue-uncapped", Image: "busybox:latest", State: "running", MemoryBytes: 0},
			{ID: "3", Name: "api-rollback", Image: "ghcr.io/example/api:1.2.2", State: "exited", MemoryBytes: 512 << 20},
			{ID: "4", Name: "rogue-exited", Image: "alpine:latest", State: "exited", MemoryBytes: 0},
		},
	}
	afterExpiry := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	res := CompareDockerAt(target, badSnap, afterExpiry)
	if len(res.Diffs) != 6 {
		t.Fatalf("expected 6 diffs (prefix, min_mem, hc_substr, uncapped, rogue_exited, expired_retain), got %d: %+v", len(res.Diffs), res.Diffs)
	}
}

func TestPkgWaveBManualKernelAndSecurityBudget(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	negBudget := -1
	budget := 2

	bad := &PkgTarget{
		ManualPackages:            []string{"BadPkg", "curl", "curl"},
		KernelWaiver:              &KernelWaiverTarget{TargetVersion: "", Expires: "bad-date"},
		MaxPendingSecurityUpdates: &negBudget,
	}
	if issues := ValidatePkg(bad); len(issues) != 5 {
		t.Fatalf("expected 5 pkg validation issues, got %d: %+v", len(issues), issues)
	}

	target := &PkgTarget{
		ManualPackages: []string{"curl", "nginx"},
		KernelWaiver: &KernelWaiverTarget{
			CurrentRunning: "6.12.1-amd64",
			TargetVersion:  "6.12.9-amd64",
			Expires:        "2026-12-30",
		},
		MaxPendingSecurityUpdates: &budget,
	}
	if issues := ValidatePkg(target); len(issues) != 0 {
		t.Fatalf("unexpected pkg validation issues: %+v", issues)
	}

	// Clean: exact manual set, waiver not yet expired, security updates within budget (2 <= 2).
	cleanSnap := &PkgSnapshot{
		ManualPackages:     []string{"nginx", "curl"},
		RunningKernel:      "6.12.1-amd64",
		SecurityUpgradable: []string{"openssl", "ca-certificates"},
	}
	if res := ComparePkgAt(target, cleanSnap, now); len(res.Diffs) != 0 || res.SyncStatus != SyncSynced {
		t.Fatalf("expected clean pkg wave B result, got %s %+v", res.SyncStatus, res.Diffs)
	}

	// Target kernel reached even after expiry -> no waiver diff!
	afterExpiry := time.Date(2027, 1, 5, 0, 0, 0, 0, time.UTC)
	reachedSnap := &PkgSnapshot{
		ManualPackages:     []string{"curl", "nginx"},
		RunningKernel:      "6.12.9-amd64",
		SecurityUpgradable: []string{},
	}
	if res := ComparePkgAt(target, reachedSnap, afterExpiry); len(res.Diffs) != 0 {
		t.Fatalf("expected no diffs when target kernel reached after expiry, got %+v", res.Diffs)
	}

	// Red case: missing manual pkg, extra manual pkg, expired kernel waiver, exceeded security budget.
	badSnap := &PkgSnapshot{
		ManualPackages:     []string{"curl", "tcpdump"},
		RunningKernel:      "6.12.1-amd64",
		SecurityUpgradable: []string{"openssl", "ca-certificates", "zlib1g"},
	}
	res := ComparePkgAt(target, badSnap, afterExpiry)
	if len(res.Diffs) != 4 {
		t.Fatalf("expected 4 pkg diffs (missing manual, extra manual, expired waiver, budget exceeded), got %d: %+v", len(res.Diffs), res.Diffs)
	}
}
