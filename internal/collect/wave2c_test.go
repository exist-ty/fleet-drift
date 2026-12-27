package collect

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type fakeStatusExec struct {
	calls   []string
	runFunc func(ctx context.Context, name string, args ...string) ([]byte, error)
	stFunc  func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error)
}

func (f *fakeStatusExec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if f.runFunc != nil {
		return f.runFunc(ctx, name, args...)
	}
	return nil, errors.New("unexpected Run: " + name)
}

func (f *fakeStatusExec) RunWithStatus(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if f.stFunc != nil {
		return f.stFunc(ctx, name, args...)
	}
	return nil, nil, 0, nil
}

func TestServerConfigsCollectorNoForbiddenTokens(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "server_configs.go", nil, 0)
	if err != nil {
		t.Fatalf("parse server_configs.go: %v", err)
	}
	forbidden := []string{"/bin/sh", "/bin/bash", "sh -c", "alter", "insert", "update", "delete", "drop", "truncate", "grant", "revoke"}
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Errorf("unquote %s: %v", lit.Value, err)
			return true
		}
		for _, tok := range forbidden {
			pat := regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])` + regexp.QuoteMeta(tok) + `(?:$|[^a-z0-9_])`)
			if pat.MatchString(val) {
				t.Errorf("server_configs.go string literal contains forbidden token %q: %q", tok, val)
			}
		}
		return true
	})
}

func TestServerConfigsCollectorMasksSecretsAndStatOnlyExternalFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	redisPath := write("app.conf", "bind 127.0.0.1\nrequirepass REDIS_SECRET_XYZ\nuser default on >ACL_HASH_SECRET ~* +@all\n")
	pgbPath := write("standby.conf", "[global]\nrepo1-path = /backup\nrepo1-s3-key = S3_KEY_SECRET\nrecovery-option = primary_conninfo='password=PG_SECRET'\n")
	promHub := write("hub.yml", "global:\n  scrape_interval: 30s\nscrape_configs:\n  - job_name: app\n    password: PROM_SECRET_VAL\n")
	promDef := write("prometheus-redis-exporter", "REDIS_PASSWORD=EXPORTER_SECRET\nARGS=\"--listen=127.0.0.1:9121\"\n")
	vecPath := write("vector.json", `{"data_dir":"/var/lib/vector","api_key":"VEC_SECRET_TOKEN"}`)
	sysPath := write("99-db.conf", "vm.swappiness = 1\n")
	lrPath := write("app", "/var/log/app/*.log {\n  daily\n}\n")
	afEnvPath := write("airflow.env", "AIRFLOW__CORE__EXECUTOR=LocalExecutor\nAIRFLOW__CORE__FERNET_KEY=FERNET_SECRET\nAIRFLOW__DATABASE__SQL_ALCHEMY_CONN=postgresql://u:DB_SECRET@h/db\n")
	secretTokenPath := write("minio.token", "MINIO_BEARER_SHOULD_NEVER_BE_READ")

	// Symlink check: O_NOFOLLOW must reject symlink reads.
	symlinkPath := filepath.Join(dir, "sym.conf")
	if err := os.Symlink(redisPath, symlinkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := readRegularNoFollowBounded(symlinkPath); err == nil {
		t.Fatal("expected readRegularNoFollowBounded to reject symlink via O_NOFOLLOW")
	}

	var readPaths []string
	fs := serverConfigsFS{
		readFile: func(p string) ([]byte, error) {
			readPaths = append(readPaths, p)
			switch p {
			case "/etc/redis/app.conf":
				return os.ReadFile(redisPath)
			case "/etc/pgbackrest/standby.conf":
				return os.ReadFile(pgbPath)
			case "/etc/prometheus/hub.yml":
				return os.ReadFile(promHub)
			case "/etc/default/prometheus-redis-exporter":
				return os.ReadFile(promDef)
			case "/etc/vector/vector.json":
				return os.ReadFile(vecPath)
			case "/etc/sysctl.d/99-db.conf":
				return os.ReadFile(sysPath)
			case "/etc/logrotate.d/app":
				return os.ReadFile(lrPath)
			case "/opt/airflow/airflow.env":
				return os.ReadFile(afEnvPath)
			case "/etc/prometheus/minio.token":
				t.Fatalf("FORBIDDEN: collector attempted to read external secret file %s", p)
				return os.ReadFile(secretTokenPath)
			default:
				return nil, os.ErrNotExist
			}
		},
	}

	exec := &fakeStatusExec{
		runFunc: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "/usr/bin/stat":
				p := args[len(args)-1]
				return []byte("regular file|400|prometheus|prometheus|" + p + "\n"), nil
			case "/usr/bin/ls":
				d := args[len(args)-1]
				switch d {
				case "/etc/pgbackrest":
					return []byte("standby.conf\n"), nil
				case "/etc/prometheus":
					return []byte("hub.yml\nminio.token\n"), nil
				case "/etc/sysctl.d":
					return []byte("99-db.conf\n"), nil
				}
			case "/usr/sbin/sysctl":
				return []byte("1\n"), nil
			case "/usr/sbin/ufw":
				return []byte("Status: active\n[ 1] 443/tcp ALLOW IN Anywhere\n"), nil
			case "/usr/sbin/runuser":
				return []byte("SET\nSET\ndefault_pool|4\n"), nil
			}
			return nil, errors.New("unexpected cmd: " + name)
		},
	}

	prof := &Profile{
		ServerConfigs: &ServerConfigsProfile{
			RedisConfPath:         "/etc/redis/app.conf",
			PgBackRestDir:         "/etc/pgbackrest",
			PgBackRestFiles:       []string{"standby.conf"},
			PrometheusDir:         "/etc/prometheus",
			PrometheusHubConfig:   "/etc/prometheus/hub.yml",
			PrometheusSecretFiles: []string{"/etc/prometheus/minio.token"},
			PrometheusDefaults:    []string{"prometheus-redis-exporter"},
			VectorConfigPath:      "/etc/vector/vector.json",
			SysctlDir:             "/etc/sysctl.d",
			SysctlFiles:           []string{"99-db.conf"},
			SysctlKeys:            []string{"vm.swappiness"},
			LogrotateDir:          "/etc/logrotate.d",
			LogrotateFiles:        []string{"app"},
			UFW:                   true,
			AirflowEnvPath:        "/opt/airflow/airflow.env",
			AirflowDBPort:         5432,
			AirflowDBName:         "airflow",
		},
	}

	snap, err := collectServerConfigsWithFS(context.Background(), exec, prof, fs)
	if err != nil {
		t.Fatalf("collectServerConfigsWithFS: %v", err)
	}
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	serialized := string(rawJSON)
	for _, secret := range []string{
		"REDIS_SECRET_XYZ", "ACL_HASH_SECRET", "S3_KEY_SECRET", "PG_SECRET",
		"PROM_SECRET_VAL", "EXPORTER_SECRET", "VEC_SECRET_TOKEN",
		"FERNET_SECRET", "DB_SECRET", "MINIO_BEARER_SHOULD_NEVER_BE_READ",
	} {
		if strings.Contains(serialized, secret) {
			t.Errorf("SECRET LEAKED in serialized server_configs snapshot: %q", secret)
		}
	}
	for _, rp := range readPaths {
		if rp == "/etc/prometheus/minio.token" {
			t.Fatalf("external secret file was read: %s", rp)
		}
	}
	if snap.Prometheus.ExternalSecretStats["/etc/prometheus/minio.token"].Mode != "400" {
		t.Fatalf("expected stat-only mode 400 for minio.token, got %+v", snap.Prometheus.ExternalSecretStats)
	}
	if snap.Airflow.Pools["default_pool"] != 4 || snap.Airflow.NonSecretEnv["AIRFLOW__CORE__EXECUTOR"] != "LocalExecutor" {
		t.Fatalf("unexpected airflow snapshot: %+v", snap.Airflow)
	}
	if snap.Sysctl.Live["vm.swappiness"] != "1" || snap.UFW.Status != "active" || len(snap.UFW.Rules) != 1 {
		t.Fatalf("unexpected sysctl/ufw snapshot: sysctl=%+v ufw=%+v", snap.Sysctl, snap.UFW)
	}
}

func TestCaddyCollectorSafetyAndValidateFailure(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }

	// Reject .key in ManagedFiles before any command executes.
	execKey := &fakeStatusExec{}
	_, err := collectCaddy(context.Background(), execKey, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{"/srv/caddy/site.key"}},
	}, now)
	if err == nil || len(execKey.calls) != 0 {
		t.Fatalf("expected immediate rejection of .key managed file with 0 calls, err=%v calls=%v", err, execKey.calls)
	}

	// Reject .key in TLSCerts before any command executes.
	execCertKey := &fakeStatusExec{}
	_, err = collectCaddy(context.Background(), execCertKey, &Profile{
		Caddy: &CaddyProfile{TLSCerts: []string{"/etc/ssl/private/site.key"}},
	}, now)
	if err == nil || len(execCertKey.calls) != 0 {
		t.Fatalf("expected immediate rejection of .key tls cert with 0 calls, err=%v calls=%v", err, execCertKey.calls)
	}

	// Refuse sha256sum on non-regular managed file.
	execSym := &fakeStatusExec{
		runFunc: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/bin/stat" {
				return []byte("symbolic link|777|root|root|/srv/caddy/Caddyfile\n"), nil
			}
			return nil, errors.New("unexpected call: " + name)
		},
	}
	if _, err := collectCaddy(context.Background(), execSym, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{"/srv/caddy/Caddyfile"}},
	}, now); err == nil {
		t.Fatal("expected non-regular caddy managed file to fail sha256sum guard")
	}

	// Valid managed file + failing caddy validate + expiring cert (10 days left).
	sha := strings.Repeat("a", 64)
	execOK := &fakeStatusExec{
		runFunc: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			switch name {
			case "/usr/bin/stat":
				return []byte("regular file|644|root|root|" + args[len(args)-1] + "\n"), nil
			case "/usr/bin/openssl":
				for _, a := range args {
					if a == "-text" {
						t.Fatal("FORBIDDEN: openssl must never use -text")
					}
				}
				return []byte("notAfter=Jan 06 12:00:00 2027 GMT\n"), nil
			}
			return nil, errors.New("unexpected Run: " + name)
		},
		stFunc: func(ctx context.Context, name string, args ...string) ([]byte, []byte, int, error) {
			return nil, []byte("Error: invalid Caddyfile"), 1, nil
		},
	}
	snap, err := collectCaddyWithHasher(context.Background(), execOK, &Profile{
		Caddy: &CaddyProfile{
			MainConfig:   "/srv/caddy/Caddyfile",
			ManagedFiles: []string{"/srv/caddy/Caddyfile"},
			TLSCerts:     []string{"/etc/ssl/certs/edge.crt"},
		},
	}, now, func(string) (string, error) { return sha, nil })
	if err != nil {
		t.Fatalf("collectCaddy: %v", err)
	}
	if snap.ValidateRC == nil || *snap.ValidateRC != 1 {
		t.Fatalf("expected validate_rc=1, got %v", snap.ValidateRC)
	}
	cert := snap.TLSCerts["/etc/ssl/certs/edge.crt"]
	if cert.DaysRemaining == nil || *cert.DaysRemaining != 10 {
		t.Fatalf("expected 10 days remaining, got %+v", cert)
	}
	res := domain.CompareCaddyAt(&domain.CaddyTarget{
		ConfDir:      "/srv/caddy",
		MainConfig:   "/srv/caddy/Caddyfile",
		ManagedFiles: []domain.CaddyFileTarget{{Dest: "/srv/caddy/Caddyfile", Owner: "root", Group: "root", Mode: "0644", ExpectedSHA256: sha}},
		TLSCerts:     []domain.TLSCertTarget{{Path: "/etc/ssl/certs/edge.crt", WarnDays: 14}},
	}, snap, now())
	if res.HealthStatus != domain.HealthDegraded || res.SyncStatus != domain.SyncOutOfSync {
		t.Fatalf("expected Degraded/OutOfSync, got %s/%s (%+v)", res.SyncStatus, res.HealthStatus, res.Diffs)
	}
}

func TestProfileGuardRejectsUnsafeServerConfigsAndCaddy(t *testing.T) {
	baseDir := t.TempDir()
	uid := uint32(os.Geteuid())
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	cases := map[string]string{
		"caddy_key.yml":   "caddy:\n  managed_files:\n    - /srv/caddy/priv.key\n",
		"cert_key.yml":    "caddy:\n  tls_certs:\n    - /etc/ssl/private/priv.key\n",
		"sysctl_bad.yml":  "server_configs:\n  sysctl_files:\n    - 99-db.txt\n",
		"airflow_bad.yml": "server_configs:\n  airflow_db_name: \"airflow; DROP\"\n",
	}
	for name, body := range cases {
		p := filepath.Join(baseDir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := loadProfileWithPolicy(p, baseDir, uid); err == nil {
			t.Errorf("expected loadProfileWithPolicy(%s) to reject unsafe config", name)
		}
	}
}

func TestStatErrorHandlingSurfacesNonENOENT(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }

	// [B-1] EACCES on stat must fail collectServerConfigsWithFS and collectCaddy.
	execPerm := &fakeStatusExec{
		runFunc: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/bin/stat" {
				return nil, errors.New("command /usr/bin/stat failed: exit status 1 (stderr: stat: cannot statx: Permission denied)")
			}
			return nil, errors.New("unexpected: " + name)
		},
	}
	_, err := collectServerConfigsWithFS(context.Background(), execPerm, &Profile{
		ServerConfigs: &ServerConfigsProfile{RedisConfPath: "/etc/redis/app.conf"},
	}, serverConfigsFS{readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})
	if err == nil {
		t.Fatal("expected server_configs stat EACCES to return error")
	}
	_, err = collectCaddy(context.Background(), execPerm, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{"/srv/caddy/Caddyfile"}},
	}, now)
	if err == nil {
		t.Fatal("expected caddy stat EACCES to return error")
	}

	// [B-1] context.Canceled on stat must fail both collectors.
	execCancel := &fakeStatusExec{
		runFunc: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return nil, context.Canceled
		},
	}
	_, err = collectServerConfigsWithFS(context.Background(), execCancel, &Profile{
		ServerConfigs: &ServerConfigsProfile{RedisConfPath: "/etc/redis/app.conf"},
	}, serverConfigsFS{readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected server_configs context.Canceled, got %v", err)
	}
	_, err = collectCaddy(context.Background(), execCancel, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{"/srv/caddy/Caddyfile"}},
	}, now)
	if err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("expected caddy context.Canceled, got %v", err)
	}

	// [B-1] Genuine ENOENT (os.ErrNotExist) is allowed and leaves file absent.
	execMissing := &fakeStatusExec{
		runFunc: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/bin/stat" {
				return nil, os.ErrNotExist
			}
			return nil, errors.New("unexpected: " + name)
		},
	}
	scSnap, err := collectServerConfigsWithFS(context.Background(), execMissing, &Profile{
		ServerConfigs: &ServerConfigsProfile{RedisConfPath: "/etc/redis/app.conf"},
	}, serverConfigsFS{readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})
	if err != nil || scSnap.Redis != nil {
		t.Fatalf("expected nil redis on ENOENT, err=%v snap=%+v", err, scSnap)
	}
	cdSnap, err := collectCaddy(context.Background(), execMissing, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{"/srv/caddy/Caddyfile"}},
	}, now)
	if err != nil || len(cdSnap.Files) != 0 {
		t.Fatalf("expected empty caddy files on ENOENT, err=%v snap=%+v", err, cdSnap)
	}

	// [N-2] Out-of-range AirflowDBPort must fail explicitly.
	_, err = collectServerConfigsWithFS(context.Background(), execMissing, &Profile{
		ServerConfigs: &ServerConfigsProfile{AirflowDBPort: 70000, AirflowDBName: "airflow"},
	}, serverConfigsFS{readFile: func(string) ([]byte, error) { return nil, os.ErrNotExist }})
	if err == nil {
		t.Fatal("expected AirflowDBPort=70000 to fail")
	}
}
