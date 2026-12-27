package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

// dockerInspectFormat is the FIXED safe Go template passed to `docker inspect`.
// It intentionally excludes .Config.Env, .Mounts, and .HostConfig.Binds.
// .Config.Healthcheck.Test is decoded safely and passed through domain.Redact before storage.
const dockerInspectFormat = `{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Config.Image}},"state":{{json .State.Status}},"status":{{json .State.Status}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}""{{end}},"healthcheck_test":{{with index .Config "Healthcheck"}}{{with index . "Test"}}{{json .}}{{else}}null{{end}}{{else}}null{{end}},"restart_policy":{{json .HostConfig.RestartPolicy.Name}},"memory_bytes":{{json .HostConfig.Memory}},"memory_swap_bytes":{{with index .HostConfig "MemorySwap"}}{{json .}}{{else}}0{{end}},"nano_cpus":{{json .HostConfig.NanoCpus}},"pids_limit":{{with index .HostConfig "PidsLimit"}}{{json .}}{{else}}null{{end}},"cgroup_parent":{{with index .HostConfig "CgroupParent"}}{{json .}}{{else}}""{{end}},"oom_score_adj":{{with index .HostConfig "OomScoreAdj"}}{{json .}}{{else}}0{{end}},"stop_timeout_seconds":{{with index .Config "StopTimeout"}}{{json .}}{{else}}null{{end}}}`

type dockerInspectRaw struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Image              string `json:"image"`
	State              string `json:"state"`
	Status             string `json:"status"`
	Health             string `json:"health,omitempty"`
	HealthcheckTest    any    `json:"healthcheck_test,omitempty"`
	RestartPolicy      string `json:"restart_policy,omitempty"`
	MemoryBytes        int64  `json:"memory_bytes"`
	MemorySwapBytes    *int64 `json:"memory_swap_bytes,omitempty"`
	NanoCPUs           int64  `json:"nano_cpus"`
	PidsLimit          *int64 `json:"pids_limit,omitempty"`
	CgroupParent       string `json:"cgroup_parent,omitempty"`
	OomScoreAdj        *int   `json:"oom_score_adj,omitempty"`
	StopTimeoutSeconds *int   `json:"stop_timeout_seconds,omitempty"`
}

func decodeHealthcheckTest(v any) (string, error) {
	switch t := v.(type) {
	case nil:
		return "", nil
	case string:
		return strings.TrimSpace(t), nil
	case []any:
		parts := make([]string, 0, len(t))
		for i, item := range t {
			s, ok := item.(string)
			if !ok {
				return "", fmt.Errorf("healthcheck_test[%d]: expected string, got %T", i, item)
			}
			parts = append(parts, s)
		}
		return strings.TrimSpace(strings.Join(parts, " ")), nil
	default:
		return "", fmt.Errorf("healthcheck_test: expected string or string array, got %T", v)
	}
}

var containerIDRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

// DockerInspectFormat returns the fixed safe template used for `docker inspect`.
func DockerInspectFormat() string {
	return dockerInspectFormat
}

func isDockerInspectVanishedOnly(stderr string) bool {
	matched := false
	for _, rawLine := range strings.Split(stderr, "\n") {
		line := strings.TrimSpace(strings.ToLower(rawLine))
		if line == "" {
			continue
		}
		if !strings.Contains(line, "no such object") && !strings.Contains(line, "no such container") {
			return false
		}
		matched = true
	}
	return matched
}

func collectDocker(ctx context.Context, exec CommandExecutor) (*domain.DockerSnapshot, error) {
	psOut, err := exec.Run(ctx, "/usr/bin/docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}\t{{.Status}}")
	if err != nil {
		return nil, fmt.Errorf("docker ps: %w", err)
	}
	statusByID := make(map[string]string)
	var ids []string
	for _, rawLine := range strings.Split(string(psOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		id, status, ok := strings.Cut(line, "\t")
		if !ok {
			continue
		}
		id = strings.TrimSpace(id)
		if !containerIDRe.MatchString(id) {
			return nil, fmt.Errorf("unexpected container ID %q from docker ps", id)
		}
		ids = append(ids, id)
		statusByID[id] = strings.TrimSpace(status)
	}
	if len(ids) == 0 {
		return &domain.DockerSnapshot{Containers: []domain.DockerContainerActual{}}, nil
	}

	args := make([]string, 0, 3+len(ids))
	args = append(args, "inspect", "--format", dockerInspectFormat)
	args = append(args, ids...)
	var inspOut []byte
	if se, ok := exec.(StatusExecutor); ok {
		stdout, stderr, rc, runErr := se.RunWithStatus(ctx, "/usr/bin/docker", args...)
		if runErr != nil {
			return nil, fmt.Errorf("docker inspect: %w", runErr)
		}
		if rc != 0 && !isDockerInspectVanishedOnly(string(stderr)) {
			return nil, fmt.Errorf("docker inspect failed (rc=%d): %s", rc, domain.Redact(strings.TrimSpace(string(stderr))))
		}
		inspOut = stdout
	} else {
		var runErr error
		inspOut, runErr = exec.Run(ctx, "/usr/bin/docker", args...)
		if runErr != nil {
			return nil, fmt.Errorf("docker inspect: %w", runErr)
		}
	}

	containers := make([]domain.DockerContainerActual, 0, len(ids))
	for _, rawLine := range strings.Split(string(inspOut), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		var raw dockerInspectRaw
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("decode docker inspect line: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("decode docker inspect line: unexpected trailing data")
		}
		hcTest, err := decodeHealthcheckTest(raw.HealthcheckTest)
		if err != nil {
			return nil, fmt.Errorf("decode docker inspect line: %w", err)
		}
		c := domain.DockerContainerActual{
			ID:                 raw.ID,
			Name:               strings.TrimPrefix(raw.Name, "/"),
			Image:              domain.Redact(raw.Image),
			State:              raw.State,
			Status:             raw.Status,
			Health:             raw.Health,
			HealthcheckTest:    domain.Redact(hcTest),
			RestartPolicy:      raw.RestartPolicy,
			MemoryBytes:        raw.MemoryBytes,
			MemorySwapBytes:    raw.MemorySwapBytes,
			NanoCPUs:           raw.NanoCPUs,
			PidsLimit:          raw.PidsLimit,
			CgroupParent:       raw.CgroupParent,
			OomScoreAdj:        raw.OomScoreAdj,
			StopTimeoutSeconds: raw.StopTimeoutSeconds,
		}
		if psStatus, ok := statusByID[c.ID]; ok && psStatus != "" {
			c.Status = psStatus
		}
		c.Status = domain.Redact(c.Status)
		containers = append(containers, c)
	}
	slices.SortFunc(containers, func(a, b domain.DockerContainerActual) int {
		return strings.Compare(a.Name, b.Name)
	})
	return &domain.DockerSnapshot{Containers: containers}, nil
}
