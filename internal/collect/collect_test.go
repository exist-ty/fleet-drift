package collect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"text/template"
	"time"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

type fakeExec struct {
	mu      sync.Mutex
	calls   [][]string
	outputs map[string]string
	errs    map[string]error
	onRun   func(ctx context.Context, key string)
}

func (f *fakeExec) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	key := name
	if len(args) > 0 {
		key = name + " " + args[0]
	}
	f.mu.Lock()
	f.calls = append(f.calls, call)
	err, hasErr := f.errs[key]
	out := f.outputs[key]
	onRun := f.onRun
	f.mu.Unlock()

	if onRun != nil {
		onRun(ctx, key)
	}
	if hasErr {
		return nil, err
	}
	return []byte(out), nil
}

func TestCollectorRefusesUnsafeProfilePath(t *testing.T) {
	baseDir := t.TempDir()
	// t.TempDir inherits process umask (e.g. 0002 -> 0775); explicitly set 0755 for the valid-dir baseline.
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	outsideDir := t.TempDir()
	myUID := uint32(os.Geteuid())

	validPath := filepath.Join(baseDir, "valid.yml")
	if err := os.WriteFile(validPath, []byte("systemd_units:\n  - nginx.service\n"), 0o644); err != nil {
		t.Fatalf("write valid profile: %v", err)
	}
	if _, err := loadProfileWithPolicy(validPath, baseDir, myUID); err != nil {
		t.Fatalf("expected valid profile to load, got: %v", err)
	}

	// Wrong owner UID.
	if _, err := loadProfileWithPolicy(validPath, baseDir, myUID+1); err == nil {
		t.Errorf("expected wrong-UID profile to be rejected")
	}

	// Group-writable and world-writable.
	gwPath := filepath.Join(baseDir, "gw.yml")
	if err := os.WriteFile(gwPath, []byte("systemd_units: []\n"), 0o664); err != nil {
		t.Fatalf("write gw profile: %v", err)
	}
	if err := os.Chmod(gwPath, 0o664); err != nil {
		t.Fatalf("chmod gw profile: %v", err)
	}
	if _, err := loadProfileWithPolicy(gwPath, baseDir, myUID); err == nil {
		t.Errorf("expected group-writable profile to be rejected")
	}

	// Outside base dir and traversal.
	outFile := filepath.Join(outsideDir, "outside.yml")
	if err := os.WriteFile(outFile, []byte("systemd_units: []\n"), 0o644); err != nil {
		t.Fatalf("write outside profile: %v", err)
	}
	if _, err := loadProfileWithPolicy(outFile, baseDir, myUID); err == nil {
		t.Errorf("expected outside profile to be rejected")
	}
	if _, err := loadProfileWithPolicy(filepath.Join(baseDir, "..", filepath.Base(outsideDir), "outside.yml"), baseDir, myUID); err == nil {
		t.Errorf("expected traversal profile to be rejected")
	}
	if _, err := loadProfileWithPolicy("relative/profile.yml", baseDir, myUID); err == nil {
		t.Errorf("expected relative profile path to be rejected")
	}

	// Symlink escaping baseDir.
	linkPath := filepath.Join(baseDir, "escape.yml")
	if err := os.Symlink(outFile, linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if _, err := loadProfileWithPolicy(linkPath, baseDir, myUID); err == nil {
		t.Errorf("expected symlink profile to be rejected")
	}

	// Invalid systemd unit name in profile.
	badUnit := filepath.Join(baseDir, "bad-unit.yml")
	if err := os.WriteFile(badUnit, []byte("systemd_units:\n  - \"nginx;rm -rf /\"\n"), 0o644); err != nil {
		t.Fatalf("write bad unit profile: %v", err)
	}
	if _, err := loadProfileWithPolicy(badUnit, baseDir, myUID); err == nil {
		t.Errorf("expected invalid systemd unit in profile to be rejected")
	}

	// Unknown YAML field rejected via KnownFields(true).
	unknownField := filepath.Join(baseDir, "unknown.yml")
	if err := os.WriteFile(unknownField, []byte("unexpected_key: 1\n"), 0o644); err != nil {
		t.Fatalf("write unknown field profile: %v", err)
	}
	if _, err := loadProfileWithPolicy(unknownField, baseDir, myUID); err == nil {
		t.Errorf("expected unknown YAML field in profile to be rejected")
	}

	// Group-writable base directory rejected.
	if err := os.Chmod(baseDir, 0o775); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	if _, err := loadProfileWithPolicy(validPath, baseDir, myUID); err == nil {
		t.Errorf("expected group-writable base directory to be rejected")
	}
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("restore baseDir mode: %v", err)
	}

	// N-18: group-writable intermediate subdirectory rejected.
	subDir := filepath.Join(baseDir, "hosts")
	if err := os.Mkdir(subDir, 0o755); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}
	subProfile := filepath.Join(subDir, "db-01.yml")
	if err := os.WriteFile(subProfile, []byte("systemd_units:\n  - nginx.service\n"), 0o644); err != nil {
		t.Fatalf("write subProfile: %v", err)
	}
	if _, err := loadProfileWithPolicy(subProfile, baseDir, myUID); err != nil {
		t.Fatalf("expected valid nested profile to load, got: %v", err)
	}
	if err := os.Chmod(subDir, 0o775); err != nil {
		t.Fatalf("chmod subDir: %v", err)
	}
	if _, err := loadProfileWithPolicy(subProfile, baseDir, myUID); err == nil {
		t.Errorf("expected group-writable intermediate directory to be rejected")
	}
	if err := os.Chmod(subDir, 0o755); err != nil {
		t.Fatalf("restore subDir mode: %v", err)
	}
	// N-18: intra-root symlink intermediate directory rejected.
	symSub := filepath.Join(baseDir, "hosts-link")
	if err := os.Symlink(subDir, symSub); err != nil {
		t.Fatalf("symlink subDir: %v", err)
	}
	if _, err := loadProfileWithPolicy(filepath.Join(symSub, "db-01.yml"), baseDir, myUID); err == nil {
		t.Errorf("expected symlink intermediate directory to be rejected")
	}
}

func TestDockerNeverReadsConfigEnv(t *testing.T) {
	tmpl := DockerInspectFormat()
	for _, forbidden := range []string{".Config.Env", "Env", ".Mounts", "Binds"} {
		if strings.Contains(tmpl, forbidden) {
			t.Fatalf("docker inspect template contains forbidden secret-bearing field %q: %s", forbidden, tmpl)
		}
	}

	// Verify strict decoding rejects any injected "env" key.
	badExec := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/docker ps":      "0123456789ab\tUp 2 hours\n",
			"/usr/bin/docker inspect": `{"id":"0123456789ab","name":"/app","image":"nginx:1.30","state":"running","status":"running","health":"healthy","restart_policy":"always","memory_bytes":100,"nano_cpus":500,"env":["SECRET=1"]}` + "\n",
		},
	}
	if _, err := collectDocker(context.Background(), badExec); err == nil {
		t.Fatalf("expected collectDocker to reject unexpected 'env' field")
	}

	// Verify valid non-secret output (including extended fields and null stop_timeout) parses cleanly.
	goodExec := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/docker ps":      "0123456789ab\tUp 2 hours (healthy)\n",
			"/usr/bin/docker inspect": `{"id":"0123456789ab","name":"/app","image":"nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","state":"running","status":"running","health":"healthy","restart_policy":"unless-stopped","memory_bytes":536870912,"memory_swap_bytes":805306368,"nano_cpus":1000000000,"pids_limit":128,"cgroup_parent":"app.slice","oom_score_adj":-500,"stop_timeout_seconds":null}` + "\n",
		},
	}
	snap, err := collectDocker(context.Background(), goodExec)
	if err != nil {
		t.Fatalf("collectDocker valid: %v", err)
	}
	if len(snap.Containers) != 1 || snap.Containers[0].Name != "app" || snap.Containers[0].Health != "healthy" {
		t.Fatalf("unexpected docker snapshot: %+v", snap)
	}
	gotC := snap.Containers[0]
	if gotC.MemorySwapBytes == nil || *gotC.MemorySwapBytes != 805306368 ||
		gotC.PidsLimit == nil || *gotC.PidsLimit != 128 ||
		gotC.CgroupParent != "app.slice" ||
		gotC.OomScoreAdj == nil || *gotC.OomScoreAdj != -500 ||
		gotC.StopTimeoutSeconds != nil {
		t.Fatalf("unexpected extended docker fields: %+v", gotC)
	}

	trailingExec := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/docker ps":      "0123456789ab\tUp 2 hours\n",
			"/usr/bin/docker inspect": `{"id":"0123456789ab","name":"/app","image":"nginx:1.30","state":"running","status":"running","health":"healthy","restart_policy":"always","memory_bytes":100,"nano_cpus":500}{}` + "\n",
		},
	}
	if _, err := collectDocker(context.Background(), trailingExec); err == nil {
		t.Fatalf("expected collectDocker to reject trailing JSON data")
	}
}

func TestCollectFailedUnitsAndRedactionAndFailClosed(t *testing.T) {
	// B-5: mount, socket, and \x2d escaped units must NOT be silently dropped.
	sdExec := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/systemctl --failed": "var-lib-postgresql\\x2d18.mount loaded failed failed PG mount\ndocker.socket loaded failed failed Docker socket\n",
		},
	}
	sdSnap, err := collectSystemd(context.Background(), sdExec, &Profile{})
	if err != nil {
		t.Fatalf("collectSystemd failed units: %v", err)
	}
	if len(sdSnap.FailedUnits) != 2 {
		t.Fatalf("expected 2 failed units (mount + socket), got %v", sdSnap.FailedUnits)
	}

	// B-6: apt-get -s failure must fail closed.
	pkgErrExec := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/dpkg-query -W": "nginx\t1.30.7-1~trixie\tinstall ok installed\n",
		},
		errs: map[string]error{
			"/usr/bin/apt-get -s": errors.New("apt-get failed"),
		},
	}
	if _, err := collectPkg(context.Background(), pkgErrExec); err == nil {
		t.Fatalf("expected collectPkg to fail closed when apt-get -s fails")
	}

	// B-7: CIFS password=... in findmnt must be redacted.
	htExec := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/ss -tlnp":       "",
			"/usr/bin/findmnt -rn":    "/mnt/cifs //srv/share cifs rw,username=svc,password=CifsSuperSecret,uid=1000\n",
			"/usr/sbin/swapon --show": "NAME TYPE SIZE USED PRIO\n",
			"/usr/bin/docker volume":  "",
		},
	}
	htSnap, err := collectHostTopology(context.Background(), htExec, &Profile{})
	if err != nil {
		t.Fatalf("collectHostTopology: %v", err)
	}
	for _, m := range htSnap.LiveMounts {
		joined := strings.Join(m.Options, ",")
		if strings.Contains(joined, "CifsSuperSecret") {
			t.Fatalf("findmnt options leaked CIFS password: %s", joined)
		}
	}

	// N-4: non-APT files in preferences dir are skipped.
	dir := t.TempDir()
	for name, body := range map[string]string{
		"good.pref":     "Package: pgbouncer\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
		"README":        "not a pin file",
		"old.pref.bak":  "stale",
		"old.dpkg-old":  "stale",
		"extensionless": "Package: pgbouncer\nPin: origin apt.postgresql.org\nPin-Priority: 900\n",
		"notes.txt":     "ignored",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	files, err := readAptDir(dir, "", true)
	if err != nil {
		t.Fatalf("readAptDir: %v", err)
	}
	if len(files) != 2 || files["good.pref"] == "" || files["extensionless"] == "" {
		t.Fatalf("expected only good.pref and extensionless, got %v", files)
	}
}

func TestCollectorUsesFixedArgvNoShell(t *testing.T) {
	fx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/ss -tlnp":           "LISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:((\"redis-server\",pid=1,fd=5))\n",
			"/usr/bin/findmnt -rn":        "/ /dev/sda1 xfs rw,relatime\n",
			"/usr/sbin/swapon --show":     "NAME TYPE SIZE USED PRIO\n",
			"/usr/bin/docker volume":      "vol1\tlocal\n",
			"/usr/bin/systemctl --failed": "",
			"/usr/bin/systemctl show":     "Id=nginx.service\nLoadState=loaded\nSlice=apis.slice\n",
			"/usr/bin/dpkg-query -W":      "nginx\t1.30.7-1~trixie\tinstall ok installed\n",
			"/usr/bin/apt-get -s":         "Inst openssl [3.0] (3.0.1 Debian-Security:13/stable-security)\n",
			"/usr/bin/docker ps":          "",
		},
	}
	collector := &Collector{
		Exec:    fx,
		Profile: &Profile{SystemdUnits: []string{"nginx.service"}},
	}
	snap, err := collector.Collect(context.Background(), domain.AllDomains())
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if snap.SchemaVersion != domain.SchemaVersion {
		t.Fatalf("bad schema version: %d", snap.SchemaVersion)
	}
	for _, call := range fx.calls {
		if len(call) == 0 {
			continue
		}
		base := filepath.Base(call[0])
		if base == "sh" || base == "bash" || base == "dash" {
			t.Fatalf("collector invoked shell binary: %v", call)
		}
		for _, arg := range call[1:] {
			if arg == "-c" {
				t.Fatalf("collector passed shell -c flag: %v", call)
			}
		}
	}
	if snap.Pkg == nil || len(snap.Pkg.SecurityUpgradable) != 1 || snap.Pkg.SecurityUpgradable[0] != "openssl" {
		t.Fatalf("expected openssl security upgradable, got %+v", snap.Pkg)
	}
}

func TestCollectorConcurrentCancelAndDedup(t *testing.T) {
	// 1. All 4 domains execute concurrently (barrier releases once >= 2 domains are active together).
	t.Run("concurrent_execution", func(t *testing.T) {
		var active, maxActive atomic.Int32
		started := make(chan struct{}, 4)
		release := make(chan struct{})
		var releaseOnce sync.Once

		fx := &fakeExec{
			outputs: map[string]string{
				"/usr/bin/ss -tlnp":           "",
				"/usr/bin/findmnt -rn":        "/ /dev/sda1 xfs rw,relatime\n",
				"/usr/sbin/swapon --show":     "NAME TYPE SIZE USED PRIO\n",
				"/usr/bin/docker volume":      "",
				"/usr/bin/systemctl --failed": "",
				"/usr/bin/dpkg-query -W":      "nginx\t1.30\tinstall ok installed\n",
				"/usr/bin/apt-get -s":         "",
				"/usr/bin/docker ps":          "",
			},
			onRun: func(ctx context.Context, key string) {
				if key != "/usr/bin/ss -tlnp" && key != "/usr/bin/systemctl --failed" &&
					key != "/usr/bin/dpkg-query -W" && key != "/usr/bin/docker ps" {
					return
				}
				cur := active.Add(1)
				defer active.Add(-1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				started <- struct{}{}
				if cur >= 2 {
					releaseOnce.Do(func() { close(release) })
				}
				select {
				case <-release:
				case <-ctx.Done():
				}
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		snap, err := (&Collector{Exec: fx, Profile: &Profile{}}).Collect(ctx, domain.AllDomains())
		if err != nil {
			t.Fatalf("concurrent Collect failed: %v", err)
		}
		if maxActive.Load() < 2 {
			t.Fatalf("expected concurrent execution (maxActive >= 2), got %d", maxActive.Load())
		}
		if snap.HostTopology == nil || snap.Systemd == nil || snap.Pkg == nil || snap.Docker == nil {
			t.Fatalf("expected all 4 domain snapshots populated: %+v", snap)
		}
	})

	// 2. An error in one domain is isolated in DomainErrors without canceling sibling domains.
	t.Run("error_isolated_per_domain", func(t *testing.T) {
		siblingSawCancel := make(chan bool, 1)
		siblingReady := make(chan struct{})
		fx := &fakeExec{
			outputs: map[string]string{
				"/usr/bin/systemctl --failed": "",
			},
			errs: map[string]error{
				"/usr/bin/docker ps": errors.New("docker unavailable postgres://u:LeakDomErr99@db/main"),
			},
			onRun: func(ctx context.Context, key string) {
				if key == "/usr/bin/systemctl --failed" {
					close(siblingReady)
					siblingSawCancel <- (ctx.Err() != nil)
				}
				if key == "/usr/bin/docker ps" {
					<-siblingReady
				}
			},
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		snap, err := (&Collector{Exec: fx, Profile: &Profile{}}).Collect(ctx, []domain.Domain{domain.DomainSystemd, domain.DomainDocker})
		if err != nil {
			t.Fatalf("expected partial snapshot with DomainErrors, got error: %v", err)
		}
		if <-siblingSawCancel {
			t.Fatalf("sibling domain context was canceled on peer error")
		}
		if snap.Systemd == nil {
			t.Fatalf("expected healthy sibling systemd snapshot populated")
		}
		if snap.Docker != nil {
			t.Fatalf("expected failed docker snapshot to remain nil")
		}
		domErr := snap.DomainErrors[domain.DomainDocker]
		if domErr == "" {
			t.Fatalf("expected DomainErrors[docker] populated, got %+v", snap.DomainErrors)
		}
		if strings.Contains(domErr, "LeakDomErr99") {
			t.Fatalf("DomainErrors leaked secret: %s", domErr)
		}
	})

	// 2b. When ALL requested domains fail, Collect returns an error.
	t.Run("all_domains_fail_returns_error", func(t *testing.T) {
		fx := &fakeExec{
			errs: map[string]error{
				"/usr/bin/docker ps":          errors.New("docker down"),
				"/usr/bin/systemctl --failed": errors.New("systemd down"),
			},
		}
		if _, err := (&Collector{Exec: fx, Profile: &Profile{}}).Collect(context.Background(), []domain.Domain{domain.DomainSystemd, domain.DomainDocker}); err == nil {
			t.Fatalf("expected error when all requested domains fail")
		}
	})

	// 3. Duplicate domains do not race or execute collectPkg twice.
	t.Run("duplicate_domains_deduped", func(t *testing.T) {
		var pkgCalls atomic.Int32
		fx := &fakeExec{
			outputs: map[string]string{
				"/usr/bin/dpkg-query -W": "nginx\t1.30\tinstall ok installed\n",
				"/usr/bin/apt-get -s":    "",
			},
			onRun: func(_ context.Context, key string) {
				if key == "/usr/bin/dpkg-query -W" {
					pkgCalls.Add(1)
				}
			},
		}
		snap, err := (&Collector{Exec: fx, Profile: &Profile{}}).Collect(context.Background(), []domain.Domain{domain.DomainPkg, domain.DomainPkg, domain.DomainPkg})
		if err != nil {
			t.Fatalf("dedup Collect failed: %v", err)
		}
		if got := pkgCalls.Load(); got != 1 {
			t.Fatalf("expected dpkg-query to run once for duplicate pkg domains, got %d", got)
		}
		if len(snap.Domains) != 1 || snap.Domains[0] != domain.DomainPkg {
			t.Fatalf("expected deduplicated snap.Domains=[pkg], got %v", snap.Domains)
		}
	})
}

func TestDockerInspectFormatMissingOptionalKeys(t *testing.T) {
	tmpl, err := template.New("inspect").
		Option("missingkey=error").
		Funcs(template.FuncMap{
			"json": func(v any) (string, error) {
				b, err := json.Marshal(v)
				return string(b), err
			},
		}).
		Parse(DockerInspectFormat())
	if err != nil {
		t.Fatalf("parse DockerInspectFormat: %v", err)
	}

	// Simulate Docker 29 map[string]any payload where Health, Healthcheck, StopTimeout, PidsLimit,
	// MemorySwap, CgroupParent, and OomScoreAdj keys are all absent.
	basePayload := func(cfg map[string]any) map[string]any {
		return map[string]any{
			"Id":     "1234567890abcdef",
			"Name":   "/app-1",
			"Config": cfg,
			"State": map[string]any{
				"Status": "running",
			},
			"HostConfig": map[string]any{
				"RestartPolicy": map[string]any{"Name": "unless-stopped"},
				"Memory":        int64(536870912),
				"NanoCpus":      int64(0),
			},
		}
	}

	cases := []struct {
		name   string
		cfg    map[string]any
		wantHC string
	}{
		{
			name: "missing_healthcheck",
			cfg: map[string]any{
				"Image": "nginx:1.30@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			},
			wantHC: "",
		},
		{
			name: "healthcheck_without_test",
			cfg: map[string]any{
				"Image":       "nginx:1.30@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"Healthcheck": map[string]any{"Interval": int64(30000000000)},
			},
			wantHC: "",
		},
		{
			name: "healthcheck_with_test",
			cfg: map[string]any{
				"Image": "nginx:1.30@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"Healthcheck": map[string]any{
					"Test": []string{"CMD", "curl", "-f", "http://localhost"},
				},
			},
			wantHC: "CMD curl -f http://localhost",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tmpl.Execute(&buf, basePayload(tc.cfg)); err != nil {
				t.Fatalf("execute template: %v", err)
			}
			var raw dockerInspectRaw
			dec := json.NewDecoder(&buf)
			dec.DisallowUnknownFields()
			if err := dec.Decode(&raw); err != nil {
				t.Fatalf("decode rendered JSON: %v (raw: %s)", err, buf.String())
			}
			var trailing any
			if err := dec.Decode(&trailing); err != io.EOF {
				t.Fatalf("unexpected trailing data in rendered JSON")
			}
			gotHC, err := decodeHealthcheckTest(raw.HealthcheckTest)
			if err != nil {
				t.Fatalf("decodeHealthcheckTest: %v", err)
			}
			if raw.Health != "" || raw.PidsLimit != nil || raw.StopTimeoutSeconds != nil || raw.MemoryBytes != 536870912 || gotHC != tc.wantHC {
				t.Fatalf("unexpected decoded values: raw=%+v hc=%q wantHC=%q", raw, gotHC, tc.wantHC)
			}
		})
	}
}

func TestCollectHostTopologyNftablesAndProfileGuard(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	myUID := uint32(os.Geteuid())

	validProfile := filepath.Join(baseDir, "nft-valid.yml")
	if err := os.WriteFile(validProfile, []byte("nftables_table: \"inet host_firewall\"\nnftables_chain: \"input\"\n"), 0o644); err != nil {
		t.Fatalf("write valid profile: %v", err)
	}
	prof, err := loadProfileWithPolicy(validProfile, baseDir, myUID)
	if err != nil {
		t.Fatalf("expected valid nftables profile, got: %v", err)
	}
	if prof.NftablesTable != "inet host_firewall" || prof.NftablesChain != "input" {
		t.Fatalf("unexpected profile nftables fields: %+v", prof)
	}

	for name, body := range map[string]string{
		"bad_family": "nftables_table: \"bogus host_firewall\"\n",
		"bad_inject": "nftables_table: \"inet fw;id\"\n",
		"bad_chain":  "nftables_table: \"inet host_firewall\"\nnftables_chain: \"input;id\"\n",
	} {
		p := filepath.Join(baseDir, name+".yml")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if _, err := loadProfileWithPolicy(p, baseDir, myUID); err == nil {
			t.Errorf("expected profile guard to reject %s", name)
		}
	}

	// Default chain "input" + fixed argv ["/usr/sbin/nft", "list", "table", "inet", "host_firewall"].
	validOut := "table inet host_firewall {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiifname \"lo\" accept\n\t}\n}\n"
	fx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/ss -tlnp":       "",
			"/usr/bin/findmnt -rn":    "/ /dev/sda1 ext4 rw\n",
			"/usr/sbin/swapon --show": "NAME TYPE SIZE USED PRIO\n",
			"/usr/bin/docker volume":  "",
			"/usr/sbin/nft list":      validOut,
		},
	}
	snap, err := collectHostTopology(context.Background(), fx, &Profile{NftablesTable: "inet host_firewall"})
	if err != nil {
		t.Fatalf("collectHostTopology nftables: %v", err)
	}
	if snap.Nftables == nil || snap.Nftables.Policy != "drop" || snap.Nftables.Chain != "input" || len(snap.Nftables.Rules) != 1 {
		t.Fatalf("unexpected nftables snapshot: %+v", snap.Nftables)
	}
	sawNft := false
	for _, call := range fx.calls {
		if len(call) > 0 && call[0] == "/usr/sbin/nft" {
			sawNft = true
			if strings.Join(call, "|") != "/usr/sbin/nft|list|table|inet|host_firewall" {
				t.Fatalf("unexpected nft argv: %v", call)
			}
		}
	}
	if !sawNft {
		t.Fatalf("expected /usr/sbin/nft call, got %v", fx.calls)
	}

	// Command failure fails closed.
	errFx := &fakeExec{
		outputs: fx.outputs,
		errs:    map[string]error{"/usr/sbin/nft list": errors.New("nft failed")},
	}
	if _, err := collectHostTopology(context.Background(), errFx, &Profile{NftablesTable: "inet host_firewall"}); err == nil {
		t.Fatalf("expected collectHostTopology to fail closed when nft command fails")
	}

	// Parse failure stores RawError (and degrades CompareHostTopology) rather than silently dropping.
	badParseFx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/ss -tlnp":       "",
			"/usr/bin/findmnt -rn":    "/ /dev/sda1 ext4 rw\n",
			"/usr/sbin/swapon --show": "NAME TYPE SIZE USED PRIO\n",
			"/usr/bin/docker volume":  "",
			"/usr/sbin/nft list":      "table inet host_firewall {\n",
		},
	}
	badSnap, err := collectHostTopology(context.Background(), badParseFx, &Profile{NftablesTable: "inet host_firewall"})
	if err != nil {
		t.Fatalf("expected RawError on parse failure, got error: %v", err)
	}
	if badSnap.Nftables == nil || badSnap.Nftables.RawError == "" {
		t.Fatalf("expected populated RawError, got %+v", badSnap.Nftables)
	}
	target := &domain.HostTopologyTarget{
		Nftables: &domain.NftablesTarget{
			Table: "inet host_firewall", Chain: "input", ChainType: "filter", Hook: "input", Priority: "filter", Policy: "drop",
			Rules: []string{`iifname "lo" accept`},
		},
	}
	if res := domain.CompareHostTopology(target, badSnap); res.HealthStatus != domain.HealthDegraded {
		t.Fatalf("expected HealthDegraded on RawError snapshot, got %+v", res)
	}

	// Empty NftablesTable skips /usr/sbin/nft.
	skipFx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/ss -tlnp":       "",
			"/usr/bin/findmnt -rn":    "/ /dev/sda1 ext4 rw\n",
			"/usr/sbin/swapon --show": "NAME TYPE SIZE USED PRIO\n",
			"/usr/bin/docker volume":  "",
		},
	}
	skipSnap, err := collectHostTopology(context.Background(), skipFx, &Profile{})
	if err != nil {
		t.Fatalf("collectHostTopology without nftables: %v", err)
	}
	if skipSnap.Nftables != nil {
		t.Fatalf("expected nil Nftables when table unset, got %+v", skipSnap.Nftables)
	}
	for _, call := range skipFx.calls {
		if len(call) > 0 && call[0] == "/usr/sbin/nft" {
			t.Fatalf("unexpected nft call when nftables_table unset: %v", call)
		}
	}
}
