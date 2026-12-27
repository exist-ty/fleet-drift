package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type auditStatusExec struct {
	runFn       func(ctx context.Context, name string, args ...string) ([]byte, error)
	runStatusFn func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error)
}

func (a *auditStatusExec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if a.runFn != nil {
		return a.runFn(ctx, name, args...)
	}
	return nil, fmt.Errorf("unexpected Run call: %s %v", name, args)
}

func (a *auditStatusExec) RunWithStatus(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	if a.runStatusFn != nil {
		return a.runStatusFn(ctx, name, args...)
	}
	return nil, nil, -1, fmt.Errorf("unexpected RunWithStatus call: %s %v", name, args)
}

func TestPGVersionFloor16To20(t *testing.T) {
	// 1. Domain validator rejects 15 and accepts 16.
	makeTarget := func(ver int) *domain.PostgresTarget {
		return &domain.PostgresTarget{
			Clusters: []domain.PostgresClusterTarget{{
				Name:          "main",
				PGVersion:     ver,
				Port:          5432,
				ServiceName:   fmt.Sprintf("postgresql@%d-main.service", ver),
				DataDirectory: fmt.Sprintf("/var/lib/postgresql/%d/main", ver),
			}},
		}
	}
	issues15 := domain.ValidatePostgres(makeTarget(15))
	if len(issues15) == 0 || !strings.Contains(issues15[0].Message, "16..20") {
		t.Fatalf("expected domain validation error for PG 15 mentioning 16..20, got %+v", issues15)
	}
	if issues16 := domain.ValidatePostgres(makeTarget(16)); len(issues16) != 0 {
		t.Fatalf("expected PG 16 to pass domain validation, got %+v", issues16)
	}

	// 2. Profile loader rejects 15 and accepts 16.
	baseDir := t.TempDir()
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	uid := uint32(os.Getuid())
	writeProf := func(name string, ver int) string {
		p := filepath.Join(baseDir, name)
		body := fmt.Sprintf("postgres_clusters:\n  - name: main\n    pg_version: %d\n    port: 5432\n", ver)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write profile %s: %v", name, err)
		}
		return p
	}
	if _, err := loadProfileWithPolicy(writeProf("pg15.yml", 15), baseDir, uid); err == nil {
		t.Fatal("expected loadProfileWithPolicy to reject PG 15")
	}
	if _, err := loadProfileWithPolicy(writeProf("pg16.yml", 16), baseDir, uid); err != nil {
		t.Fatalf("expected loadProfileWithPolicy to accept PG 16, got %v", err)
	}

	// 3. Collector rejects 15 and accepts 16.
	emptyFS := pgFS{
		etcBase:  t.TempDir(),
		readDir:  os.ReadDir,
		readFile: readRegularNoFollowBounded,
	}
	execOK := &auditStatusExec{
		runFn: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, nil
		},
		runStatusFn: func(_ context.Context, _ string, _ ...string) ([]byte, []byte, int, error) {
			return []byte("active\n"), nil, 0, nil
		},
	}
	_, err := collectPostgresWithFS(context.Background(), execOK, &Profile{
		PostgresClusters: []PostgresClusterProfile{{Name: "main", PGVersion: 15, Port: 5432}},
	}, emptyFS)
	if err == nil || !strings.Contains(err.Error(), "unsupported postgres version 15") {
		t.Fatalf("expected collector to reject PG 15, got %v", err)
	}
	snap16, err := collectPostgresWithFS(context.Background(), execOK, &Profile{
		PostgresClusters: []PostgresClusterProfile{{Name: "main", PGVersion: 16, Port: 5432}},
	}, emptyFS)
	if err != nil || len(snap16.Clusters) != 1 || !snap16.Clusters[0].Reachable {
		t.Fatalf("expected collector to accept PG 16, got snap=%+v err=%v", snap16, err)
	}
}

func TestPostgresSystemctlIsActiveStatusAndError(t *testing.T) {
	emptyFS := pgFS{
		etcBase:  t.TempDir(),
		readDir:  os.ReadDir,
		readFile: readRegularNoFollowBounded,
	}
	prof := &Profile{
		PostgresClusters: []PostgresClusterProfile{{Name: "main", PGVersion: 16, Port: 5432}},
	}

	// Exit code 3 preserves "failed" state without marking it as an exec error.
	failedExec := &auditStatusExec{
		runFn: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, nil
		},
		runStatusFn: func(_ context.Context, name string, _ ...string) ([]byte, []byte, int, error) {
			if name == "/usr/bin/systemctl" {
				return []byte("failed\n"), nil, 3, nil
			}
			return nil, nil, 0, nil
		},
	}
	snap, err := collectPostgresWithFS(context.Background(), failedExec, prof, emptyFS)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if snap.Clusters[0].ActiveState != "failed" || snap.Clusters[0].Error != "" {
		t.Fatalf("expected ActiveState=failed and empty Error, got %+v", snap.Clusters[0])
	}

	// Real DeadlineExceeded sets ActiveState="unknown" and non-empty Error.
	timeoutExec := &auditStatusExec{
		runStatusFn: func(_ context.Context, name string, _ ...string) ([]byte, []byte, int, error) {
			if name == "/usr/bin/systemctl" {
				return nil, nil, -1, context.DeadlineExceeded
			}
			return nil, nil, 0, nil
		},
	}
	snapTimeout, err := collectPostgresWithFS(context.Background(), timeoutExec, prof, emptyFS)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c := snapTimeout.Clusters[0]
	if c.ActiveState != "unknown" || !strings.Contains(c.Error, context.DeadlineExceeded.Error()) {
		t.Fatalf("expected ActiveState=unknown with deadline error, got %+v", c)
	}
}

func TestCLocaleEnvStripsExistingLocaleVars(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"LC_ALL=ru_RU.UTF-8",
		"LC_MESSAGES=de_DE.UTF-8",
		"LANG=ru_RU.UTF-8",
		"LANGUAGE=ru:en",
		"LANGLIST=keep",
	}
	got := cLocaleEnv(in)
	want := []string{
		"PATH=/usr/bin",
		"LANGLIST=keep",
		"LC_ALL=C",
		"LANG=C",
		"LANGUAGE=C",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("cLocaleEnv = %v, want %v", got, want)
	}
}

func TestLimitedBufferExactAndOverflow(t *testing.T) {
	exact := &limitedBuffer{limit: 5}
	n, err := exact.Write([]byte("12345"))
	if err != nil || n != 5 || exact.exceeded || exact.String() != "12345" {
		t.Fatalf("exact write failed: n=%d err=%v exceeded=%v val=%q", n, err, exact.exceeded, exact.String())
	}

	over := &limitedBuffer{limit: 5}
	n, err = over.Write([]byte("1234567"))
	if err != nil || n != 7 || !over.exceeded || over.String() != "12345" {
		t.Fatalf("overflow write failed: n=%d err=%v exceeded=%v val=%q", n, err, over.exceeded, over.String())
	}
	// Additional writes after overflow remain capped and keep exceeded=true.
	n, err = over.Write([]byte("xyz"))
	if err != nil || n != 3 || !over.exceeded || over.String() != "12345" {
		t.Fatalf("post-overflow write failed: n=%d err=%v exceeded=%v val=%q", n, err, over.exceeded, over.String())
	}
}

func TestHostTopologyMissingDockerVsTimeout(t *testing.T) {
	makeExec := func(dockerErr error) CommandExecutor {
		return &auditStatusExec{
			runFn: func(_ context.Context, name string, _ ...string) ([]byte, error) {
				switch name {
				case "/usr/bin/ss":
					return []byte("State Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"), nil
				case "/usr/bin/findmnt":
					return []byte("/ /dev/sda1 ext4 rw,relatime\n"), nil
				case "/usr/sbin/swapon":
					return []byte("NAME TYPE SIZE\n"), nil
				case "/usr/bin/docker":
					return nil, dockerErr
				default:
					return nil, fmt.Errorf("unexpected cmd %s", name)
				}
			},
		}
	}

	snap, err := collectHostTopology(context.Background(), makeExec(&exec.Error{Name: "/usr/bin/docker", Err: exec.ErrNotFound}), &Profile{})
	if err != nil {
		t.Fatalf("expected missing docker binary to be tolerated, got %v", err)
	}
	if len(snap.DockerVolumes) != 0 {
		t.Fatalf("expected empty DockerVolumes, got %+v", snap.DockerVolumes)
	}

	if _, err := collectHostTopology(context.Background(), makeExec(context.DeadlineExceeded), &Profile{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded from docker volume ls to propagate, got %v", err)
	}
}

func TestCollectDockerVanishedOnlyTolerance(t *testing.T) {
	psOut := "0123456789ab\tUp 10 minutes\n"
	cases := []struct {
		name    string
		rc      int
		stdout  string
		stderr  string
		wantErr bool
	}{
		{
			name:    "vanished_only",
			rc:      1,
			stdout:  "",
			stderr:  "Error response from daemon: No such object: 0123456789ab\n",
			wantErr: false,
		},
		{
			name:    "daemon_error",
			rc:      1,
			stdout:  "",
			stderr:  "Cannot connect to the Docker daemon at unix:///var/run/docker.sock.\n",
			wantErr: true,
		},
		{
			name:    "empty_stderr",
			rc:      1,
			stdout:  "",
			stderr:  "",
			wantErr: true,
		},
		{
			name:    "mixed_vanished_and_permission_denied",
			rc:      1,
			stdout:  "",
			stderr:  "Error: No such object: 0123456789ab\npermission denied while trying to connect to the Docker daemon socket\n",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ex := &auditStatusExec{
				runFn: func(_ context.Context, name string, _ ...string) ([]byte, error) {
					if name == "/usr/bin/docker" {
						return []byte(psOut), nil
					}
					return nil, fmt.Errorf("unexpected %s", name)
				},
				runStatusFn: func(_ context.Context, name string, _ ...string) ([]byte, []byte, int, error) {
					if name == "/usr/bin/docker" {
						return []byte(tc.stdout), []byte(tc.stderr), tc.rc, nil
					}
					return nil, nil, -1, fmt.Errorf("unexpected %s", name)
				},
			}
			_, err := collectDocker(context.Background(), ex)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestNginxAndPgBouncerPropagateStatDeadlineExceeded(t *testing.T) {
	statTimeoutExec := &auditStatusExec{
		runFn: func(_ context.Context, name string, _ ...string) ([]byte, error) {
			switch name {
			case "/usr/bin/ls":
				return []byte(""), nil
			case "/usr/bin/stat":
				return nil, context.DeadlineExceeded
			default:
				return nil, fmt.Errorf("unexpected %s", name)
			}
		},
	}

	_, err := collectNginx(context.Background(), statTimeoutExec, &Profile{
		Nginx: &NginxProfile{
			ConfDir:      "/etc/nginx/conf.d",
			ManagedFiles: []string{"/etc/nginx/conf.d/app.conf"},
		},
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected nginx stat DeadlineExceeded to propagate, got %v", err)
	}

	_, err = collectPgBouncerWithFS(context.Background(), statTimeoutExec, &Profile{
		PgBouncer: &PgBouncerProfile{
			EtcDir: "/etc/pgbouncer",
		},
	}, pgbouncerFS{
		readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist },
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected pgbouncer stat DeadlineExceeded to propagate, got %v", err)
	}
}

func TestParseAptSecurityUpgradablesMetadataOnly(t *testing.T) {
	sim := strings.Join([]string{
		"Inst libsecurity-perl [1.0-1] (1.0-2 Debian:12/stable [amd64])",
		"Inst modsecurity-crs [3.3.4-1] (3.3.5-1 Debian:12/stable [all])",
		"Inst openssl [3.0.15-1~deb12u1] (3.0.16-1~deb12u1 Debian-Security:12/stable-security [amd64])",
		"Inst curl [7.88.1-10+deb12u7] (7.88.1-10+deb12u8 Debian-Security:12/stable-security [amd64])",
	}, "\n")
	got := parseAptSecurityUpgradables(sim)
	want := []string{"curl", "openssl"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseAptSecurityUpgradables = %v, want %v", got, want)
	}
}

func TestLoadProfileWithPolicyRejectsOversize(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	oversize := filepath.Join(baseDir, "big.yml")
	content := append([]byte("# "), bytes.Repeat([]byte("a"), maxServerConfigFileBytes)...)
	if err := os.WriteFile(oversize, content, 0o644); err != nil {
		t.Fatalf("write oversize profile: %v", err)
	}
	_, err := loadProfileWithPolicy(oversize, baseDir, uint32(os.Getuid()))
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversize profile rejection, got %v", err)
	}
}
