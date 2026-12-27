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
// It intentionally excludes .Config.Env, .Mounts, .HostConfig.Binds, and raw inspect dumps.
const dockerInspectFormat = `{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Config.Image}},"state":{{json .State.Status}},"status":{{json .State.Status}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}""{{end}},"restart_policy":{{json .HostConfig.RestartPolicy.Name}},"memory_bytes":{{json .HostConfig.Memory}},"memory_swap_bytes":{{with index .HostConfig "MemorySwap"}}{{json .}}{{else}}0{{end}},"nano_cpus":{{json .HostConfig.NanoCpus}},"pids_limit":{{with index .HostConfig "PidsLimit"}}{{json .}}{{else}}null{{end}},"cgroup_parent":{{with index .HostConfig "CgroupParent"}}{{json .}}{{else}}""{{end}},"oom_score_adj":{{with index .HostConfig "OomScoreAdj"}}{{json .}}{{else}}0{{end}},"stop_timeout_seconds":{{with index .Config "StopTimeout"}}{{json .}}{{else}}null{{end}}}`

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
		var c domain.DockerContainerActual
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return nil, fmt.Errorf("decode docker inspect line: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, fmt.Errorf("decode docker inspect line: unexpected trailing data")
		}
		c.Name = strings.TrimPrefix(c.Name, "/")
		if psStatus, ok := statusByID[c.ID]; ok && psStatus != "" {
			c.Status = psStatus
		}
		c.Image = domain.Redact(c.Image)
		c.Status = domain.Redact(c.Status)
		containers = append(containers, c)
	}
	slices.SortFunc(containers, func(a, b domain.DockerContainerActual) int {
		return strings.Compare(a.Name, b.Name)
	})
	return &domain.DockerSnapshot{Containers: containers}, nil
}
