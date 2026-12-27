package domain

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

var sha256DigestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// DockerContainerTarget describes the expected non-secret state of a container.
// It intentionally contains no Env or secret fields.
type DockerContainerTarget struct {
	Name                 string `json:"name"`
	Image                string `json:"image,omitempty"`
	ImagePrefix          string `json:"image_prefix,omitempty"`
	RequireDigestPin     bool   `json:"require_digest_pin,omitempty"`
	ExpectedState        string `json:"expected_state,omitempty"`
	RequireHealthcheck   bool   `json:"require_healthcheck,omitempty"`
	ExpectedHealth       string `json:"expected_health,omitempty"`
	HealthcheckSubstring string `json:"healthcheck_substring,omitempty"`
	RestartPolicy        string `json:"restart_policy,omitempty"`
	MemoryBytes          int64  `json:"memory_bytes,omitempty"`
	MinMemoryBytes       int64  `json:"min_memory_bytes,omitempty"`
	MemorySwapBytes      *int64 `json:"memory_swap_bytes,omitempty"`
	NanoCPUs             int64  `json:"nano_cpus,omitempty"`
	PidsLimit            *int64 `json:"pids_limit,omitempty"`
	CgroupParent         string `json:"cgroup_parent,omitempty"`
	OomScoreAdj          *int   `json:"oom_score_adj,omitempty"`
	StopTimeoutSeconds   *int   `json:"stop_timeout_seconds,omitempty"`
}

// DockerSandboxInvariants enforces host-wide container resource and rollback policies.
type DockerSandboxInvariants struct {
	RequireMemoryLimitOnRunning      bool     `json:"require_memory_limit_on_running,omitempty"`
	UncappedRunningAllowlist         []string `json:"uncapped_running_allowlist,omitempty"`
	ExpectedExitedRollbackContainers []string `json:"expected_exited_rollback_containers,omitempty"`
	ExitedRollbackRetainUntil        string   `json:"exited_rollback_retain_until,omitempty"`
}

// DockerTarget is the declarative Docker baseline.
type DockerTarget struct {
	Containers        []DockerContainerTarget  `json:"containers"`
	SandboxInvariants *DockerSandboxInvariants `json:"sandbox_invariants,omitempty"`
}

// DockerContainerActual holds strictly non-secret container metadata.
// .Config.Env is never collected, stored, or serialized here.
type DockerContainerActual struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Image              string `json:"image"`
	State              string `json:"state"`
	Status             string `json:"status"`
	Health             string `json:"health,omitempty"`
	HealthcheckTest    string `json:"healthcheck_test,omitempty"`
	RestartPolicy      string `json:"restart_policy,omitempty"`
	MemoryBytes        int64  `json:"memory_bytes"`
	MemorySwapBytes    *int64 `json:"memory_swap_bytes,omitempty"`
	NanoCPUs           int64  `json:"nano_cpus"`
	PidsLimit          *int64 `json:"pids_limit,omitempty"`
	CgroupParent       string `json:"cgroup_parent,omitempty"`
	OomScoreAdj        *int   `json:"oom_score_adj,omitempty"`
	StopTimeoutSeconds *int   `json:"stop_timeout_seconds,omitempty"`
}

// DockerSnapshot is the read-only snapshot for docker.
type DockerSnapshot struct {
	Containers []DockerContainerActual `json:"containers"`
}

// CheckImageDigestPinned reports whether image is pinned by a lowercase sha256 digest.
func CheckImageDigestPinned(image string) bool {
	return sha256DigestRe.MatchString(strings.TrimSpace(image))
}

// ValidateDocker validates the declarative Docker baseline.
func ValidateDocker(target *DockerTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainDocker, Target: t, Message: msg})
	}
	seen := make(map[string]bool, len(target.Containers))
	for _, c := range target.Containers {
		name := strings.TrimPrefix(strings.TrimSpace(c.Name), "/")
		if name == "" {
			add("<empty>", "container name must be non-empty")
			continue
		}
		if seen[name] {
			add(name, "duplicate container name")
		}
		seen[name] = true
		if strings.TrimSpace(c.Image) == "" {
			hasPolicy := c.ImagePrefix != "" || c.RequireDigestPin || c.ExpectedState != "" || c.RequireHealthcheck ||
				c.ExpectedHealth != "" || c.HealthcheckSubstring != "" || c.RestartPolicy != "" || c.MemoryBytes > 0 ||
				c.MinMemoryBytes > 0 || c.NanoCPUs > 0 || c.MemorySwapBytes != nil || c.PidsLimit != nil ||
				c.CgroupParent != "" || c.OomScoreAdj != nil || c.StopTimeoutSeconds != nil
			if !hasPolicy {
				add(name, "image or at least one container policy field must be non-empty")
			}
		} else if c.RequireDigestPin && !CheckImageDigestPinned(c.Image) {
			add(name, fmt.Sprintf("image %q is not pinned with @sha256:<64-hex>", c.Image))
		}
		if c.MemoryBytes < 0 {
			add(name, fmt.Sprintf("memory_bytes must be >= 0, got %d", c.MemoryBytes))
		}
		if c.MinMemoryBytes < 0 {
			add(name, fmt.Sprintf("min_memory_bytes must be >= 0, got %d", c.MinMemoryBytes))
		}
		if c.MemorySwapBytes != nil && *c.MemorySwapBytes < 0 {
			add(name, fmt.Sprintf("memory_swap_bytes must be >= 0, got %d", *c.MemorySwapBytes))
		}
		if c.MemoryBytes > 0 && c.MemorySwapBytes != nil && *c.MemorySwapBytes > 0 && *c.MemorySwapBytes < c.MemoryBytes {
			add(name, fmt.Sprintf("memory_swap_bytes (%d) must be >= memory_bytes (%d)", *c.MemorySwapBytes, c.MemoryBytes))
		}
		if c.NanoCPUs < 0 {
			add(name, fmt.Sprintf("nano_cpus must be >= 0, got %d", c.NanoCPUs))
		}
		if c.PidsLimit != nil && *c.PidsLimit < 0 {
			add(name, fmt.Sprintf("pids_limit must be >= 0, got %d", *c.PidsLimit))
		}
		if c.OomScoreAdj != nil && (*c.OomScoreAdj < -1000 || *c.OomScoreAdj > 1000) {
			add(name, fmt.Sprintf("oom_score_adj must be in -1000..1000, got %d", *c.OomScoreAdj))
		}
		if c.StopTimeoutSeconds != nil && *c.StopTimeoutSeconds < 0 {
			add(name, fmt.Sprintf("stop_timeout_seconds must be >= 0, got %d", *c.StopTimeoutSeconds))
		}
	}
	if inv := target.SandboxInvariants; inv != nil {
		if retain := strings.TrimSpace(inv.ExitedRollbackRetainUntil); retain != "" {
			if _, err := parseISODateUTC(retain); err != nil {
				add("sandbox_invariants", fmt.Sprintf("invalid exited_rollback_retain_until %q: %v", retain, err))
			}
		}
	}
	return issues
}

func parseISODateUTC(raw string) (time.Time, error) {
	s := strings.TrimSpace(raw)
	if len(s) != 10 {
		return time.Time{}, fmt.Errorf("expected YYYY-MM-DD")
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

// CompareDocker compares expected container baselines against a live Docker snapshot at the current UTC time.
func CompareDocker(target *DockerTarget, actual *DockerSnapshot) DomainResult {
	return CompareDockerAt(target, actual, time.Now().UTC())
}

// CompareDockerAt compares expected container baselines and sandbox invariants against a live Docker snapshot at now.
func CompareDockerAt(target *DockerTarget, actual *DockerSnapshot, now time.Time) DomainResult {
	res := DomainResult{Domain: DomainDocker, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "docker", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	actMap := make(map[string]DockerContainerActual, len(actual.Containers))
	for _, c := range actual.Containers {
		actMap[strings.TrimPrefix(c.Name, "/")] = c
	}

	for _, exp := range target.Containers {
		name := strings.TrimPrefix(exp.Name, "/")
		act, ok := actMap[name]
		if !ok {
			addDiff(&res, "containers", name, "present", "missing", exp.Image, "<missing>")
			continue
		}
		drifted := false
		if exp.Image != "" && exp.Image != act.Image {
			addDiff(&res, "containers", name, "image", "drifted", exp.Image, act.Image)
			drifted = true
		}
		if exp.ImagePrefix != "" && !strings.HasPrefix(act.Image, exp.ImagePrefix) {
			addDiff(&res, "containers", name, "image_prefix", "drifted", exp.ImagePrefix, act.Image)
			drifted = true
		}
		if exp.RequireDigestPin && !CheckImageDigestPinned(act.Image) {
			addDiff(&res, "containers", name, "digest_pin", "policy_violation", "@sha256:<64-hex>", act.Image)
			drifted = true
		}
		if exp.ExpectedState != "" && exp.ExpectedState != act.State {
			status := "drifted"
			switch strings.ToLower(act.State) {
			case "exited", "dead":
				status = "failed"
			case "restarting":
				status = "unhealthy"
			}
			addDiff(&res, "containers", name, "state", status, exp.ExpectedState, act.State)
			drifted = true
		}
		if exp.RequireHealthcheck && strings.TrimSpace(act.Health) == "" {
			addDiff(&res, "containers", name, "healthcheck", "missing", "present", "<none>")
			drifted = true
		}
		if exp.ExpectedHealth != "" && exp.ExpectedHealth != act.Health {
			status := "drifted"
			if act.Health == "unhealthy" {
				status = "unhealthy"
			}
			addDiff(&res, "containers", name, "health", status, exp.ExpectedHealth, act.Health)
			drifted = true
		}
		if exp.HealthcheckSubstring != "" {
			if strings.TrimSpace(act.HealthcheckTest) == "" {
				addDiff(&res, "containers", name, "healthcheck_test", "missing", exp.HealthcheckSubstring, "<missing>")
				drifted = true
			} else if !strings.Contains(act.HealthcheckTest, exp.HealthcheckSubstring) {
				addDiff(&res, "containers", name, "healthcheck_test", "drifted", exp.HealthcheckSubstring, act.HealthcheckTest)
				drifted = true
			}
		}
		if exp.RestartPolicy != "" && exp.RestartPolicy != act.RestartPolicy {
			addDiff(&res, "containers", name, "restart_policy", "drifted", exp.RestartPolicy, act.RestartPolicy)
			drifted = true
		}
		if exp.MemoryBytes > 0 && exp.MemoryBytes != act.MemoryBytes {
			addDiff(&res, "containers", name, "memory_bytes", "drifted",
				strconv.FormatInt(exp.MemoryBytes, 10), strconv.FormatInt(act.MemoryBytes, 10))
			drifted = true
		}
		if exp.MinMemoryBytes > 0 && act.MemoryBytes < exp.MinMemoryBytes {
			addDiff(&res, "containers", name, "min_memory_bytes", "drifted",
				fmt.Sprintf(">=%d", exp.MinMemoryBytes), strconv.FormatInt(act.MemoryBytes, 10))
			drifted = true
		}
		if exp.MemorySwapBytes != nil {
			if act.MemorySwapBytes == nil {
				addDiff(&res, "containers", name, "memory_swap_bytes", "missing",
					strconv.FormatInt(*exp.MemorySwapBytes, 10), "<missing>")
				drifted = true
			} else if *exp.MemorySwapBytes != *act.MemorySwapBytes {
				addDiff(&res, "containers", name, "memory_swap_bytes", "drifted",
					strconv.FormatInt(*exp.MemorySwapBytes, 10), strconv.FormatInt(*act.MemorySwapBytes, 10))
				drifted = true
			}
		}
		if exp.NanoCPUs > 0 && exp.NanoCPUs != act.NanoCPUs {
			addDiff(&res, "containers", name, "nano_cpus", "drifted",
				strconv.FormatInt(exp.NanoCPUs, 10), strconv.FormatInt(act.NanoCPUs, 10))
			drifted = true
		}
		if exp.PidsLimit != nil {
			if act.PidsLimit == nil {
				addDiff(&res, "containers", name, "pids_limit", "missing",
					strconv.FormatInt(*exp.PidsLimit, 10), "<missing>")
				drifted = true
			} else if *exp.PidsLimit != *act.PidsLimit {
				addDiff(&res, "containers", name, "pids_limit", "drifted",
					strconv.FormatInt(*exp.PidsLimit, 10), strconv.FormatInt(*act.PidsLimit, 10))
				drifted = true
			}
		}
		if exp.CgroupParent != "" {
			if strings.TrimSpace(act.CgroupParent) == "" {
				addDiff(&res, "containers", name, "cgroup_parent", "missing", exp.CgroupParent, "<missing>")
				drifted = true
			} else if exp.CgroupParent != act.CgroupParent {
				addDiff(&res, "containers", name, "cgroup_parent", "drifted", exp.CgroupParent, act.CgroupParent)
				drifted = true
			}
		}
		if exp.OomScoreAdj != nil {
			if act.OomScoreAdj == nil {
				addDiff(&res, "containers", name, "oom_score_adj", "missing",
					strconv.Itoa(*exp.OomScoreAdj), "<missing>")
				drifted = true
			} else if *exp.OomScoreAdj != *act.OomScoreAdj {
				addDiff(&res, "containers", name, "oom_score_adj", "drifted",
					strconv.Itoa(*exp.OomScoreAdj), strconv.Itoa(*act.OomScoreAdj))
				drifted = true
			}
		}
		if exp.StopTimeoutSeconds != nil {
			if act.StopTimeoutSeconds == nil {
				addDiff(&res, "containers", name, "stop_timeout_seconds", "missing",
					strconv.Itoa(*exp.StopTimeoutSeconds), "<missing>")
				drifted = true
			} else if *exp.StopTimeoutSeconds != *act.StopTimeoutSeconds {
				addDiff(&res, "containers", name, "stop_timeout_seconds", "drifted",
					strconv.Itoa(*exp.StopTimeoutSeconds), strconv.Itoa(*act.StopTimeoutSeconds))
				drifted = true
			}
		}
		if !drifted {
			res.Matched++
		}
	}

	if inv := target.SandboxInvariants; inv != nil {
		allowSet := make(map[string]bool, len(inv.UncappedRunningAllowlist))
		for _, n := range inv.UncappedRunningAllowlist {
			if name := strings.TrimPrefix(strings.TrimSpace(n), "/"); name != "" {
				allowSet[name] = true
			}
		}
		expectedExitedSet := make(map[string]bool, len(inv.ExpectedExitedRollbackContainers))
		for _, n := range inv.ExpectedExitedRollbackContainers {
			if name := strings.TrimPrefix(strings.TrimSpace(n), "/"); name != "" {
				expectedExitedSet[name] = true
			}
		}

		actNames := make([]string, 0, len(actMap))
		for n := range actMap {
			actNames = append(actNames, n)
		}
		slices.Sort(actNames)

		for _, name := range actNames {
			act := actMap[name]
			state := strings.ToLower(act.State)
			if inv.RequireMemoryLimitOnRunning && state == "running" {
				if act.MemoryBytes <= 0 && !allowSet[name] {
					addDiff(&res, "sandbox_invariants", name, "memory_bytes", "policy_violation", ">0", "0")
				} else {
					res.Matched++
				}
			}
			if state == "exited" && !expectedExitedSet[name] {
				addDiff(&res, "sandbox_invariants", name, "exited_container", "policy_violation", "not exited", act.State)
			}
		}

		if retainRaw := strings.TrimSpace(inv.ExitedRollbackRetainUntil); retainRaw != "" {
			retainDate, err := parseISODateUTC(retainRaw)
			if err != nil {
				addDiff(&res, "sandbox_invariants", "exited_rollback_retain_until", "retain_until", "policy_violation", "YYYY-MM-DD", retainRaw)
			} else {
				today := now.UTC().Truncate(24 * time.Hour)
				if today.After(retainDate) {
					exitedNames := make([]string, 0, len(expectedExitedSet))
					for n := range expectedExitedSet {
						exitedNames = append(exitedNames, n)
					}
					slices.Sort(exitedNames)
					for _, name := range exitedNames {
						if act, ok := actMap[name]; ok && strings.ToLower(act.State) == "exited" {
							addDiff(&res, "sandbox_invariants", name, "exited_rollback_retain_until", "policy_violation", "<="+retainRaw, today.Format("2006-01-02"))
						}
					}
				}
			}
		}
	}

	res.ComputeStatus()
	return res
}
