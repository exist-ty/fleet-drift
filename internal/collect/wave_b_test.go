package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCollectSystemdWaveBAndEnvironmentRedaction(t *testing.T) {
	fx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/systemctl --failed": "",
			"/usr/bin/systemctl show": strings.Join([]string{
				"Id=prune.timer",
				"LoadState=loaded",
				"UnitFileState=enabled",
				"OnFailure=ops-unit-failed@prune.service",
				"TimersCalendar={ OnCalendar=*-*-* 03:40:00 ; next_elapse=Mon 2026-12-28 03:40:00 MSK }",
				"RandomizedDelayUSec=15min",
				"Persistent=yes",
				"",
				"Id=worker.service",
				"LoadState=loaded",
				"UnitFileState=static",
				"Nice=15",
				"StateDirectory=worker",
				`Environment=LOG_LEVEL=info API_KEY=SuperSecretKey123 DB_PASSWORD="p w" NOTE="token=InlineTok999"`,
				"",
			}, "\n"),
		},
	}
	prof := &Profile{SystemdUnits: []string{"prune.timer", "worker.service"}}
	snap, err := collectSystemd(context.Background(), fx, prof)
	if err != nil {
		t.Fatalf("collectSystemd: %v", err)
	}
	if len(snap.Units) != 2 {
		t.Fatalf("expected 2 units, got %d", len(snap.Units))
	}
	envVal := snap.Units[1].Properties["Environment"]
	for _, secret := range []string{"SuperSecretKey123", "p w", "InlineTok999"} {
		if strings.Contains(envVal, secret) {
			t.Fatalf("secret %q leaked in collected systemd Environment: %q", secret, envVal)
		}
	}
	if !strings.Contains(envVal, "LOG_LEVEL=info") || !strings.Contains(envVal, "API_KEY=<REDACTED>") || !strings.Contains(envVal, "DB_PASSWORD=<REDACTED>") {
		t.Fatalf("unexpected redacted Environment: %q", envVal)
	}
}

func TestCollectDockerHealthcheckTestRedactionAndDecode(t *testing.T) {
	fx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/docker ps":      "0123456789ab\tUp 1 hour (healthy)\n",
			"/usr/bin/docker inspect": `{"id":"0123456789ab","name":"/app","image":"nginx:1.30","state":"running","status":"running","health":"healthy","healthcheck_test":["CMD","curl","-H","Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9","http://localhost/health"],"restart_policy":"always","memory_bytes":100,"nano_cpus":500}` + "\n",
		},
	}
	snap, err := collectDocker(context.Background(), fx)
	if err != nil {
		t.Fatalf("collectDocker: %v", err)
	}
	hc := snap.Containers[0].HealthcheckTest
	if strings.Contains(hc, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9") {
		t.Fatalf("bearer token leaked in HealthcheckTest: %q", hc)
	}
	if !strings.Contains(hc, "http://localhost/health") {
		t.Fatalf("expected health endpoint preserved in HealthcheckTest, got %q", hc)
	}

	// Non-string array element must fail closed.
	badFX := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/docker ps":      "0123456789ab\tUp 1 hour\n",
			"/usr/bin/docker inspect": `{"id":"0123456789ab","name":"/app","image":"nginx:1.30","state":"running","status":"running","healthcheck_test":["CMD",123],"restart_policy":"always","memory_bytes":100,"nano_cpus":500}` + "\n",
		},
	}
	if _, err := collectDocker(context.Background(), badFX); err == nil {
		t.Fatal("expected non-string healthcheck_test element to fail")
	}
}

func TestCollectPkgManualPackagesAndKernel(t *testing.T) {
	fx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/dpkg-query -W":       "nginx\t1.30.0-1\tinstall ok installed\n",
			"/usr/bin/apt-get -s":          "",
			"/usr/bin/apt-mark showmanual": "nginx\ncurl\nnginx\n\n",
			"/usr/bin/uname -r":            "6.12.9-amd64\n",
		},
	}
	snap, err := collectPkg(context.Background(), fx)
	if err != nil {
		t.Fatalf("collectPkg: %v", err)
	}
	if strings.Join(snap.ManualPackages, ",") != "curl,nginx" {
		t.Fatalf("expected sorted deduplicated manual packages [curl nginx], got %v", snap.ManualPackages)
	}
	if snap.RunningKernel != "6.12.9-amd64" {
		t.Fatalf("expected running kernel 6.12.9-amd64, got %q", snap.RunningKernel)
	}

	// Missing apt-mark / uname binaries degrade gracefully to empty values.
	missingFX := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/dpkg-query -W": "nginx\t1.30.0-1\tinstall ok installed\n",
			"/usr/bin/apt-get -s":    "",
		},
		errs: map[string]error{
			"/usr/bin/apt-mark showmanual": &exec.Error{Name: "/usr/bin/apt-mark", Err: exec.ErrNotFound},
			"/usr/bin/uname -r":            &exec.Error{Name: "/usr/bin/uname", Err: exec.ErrNotFound},
		},
	}
	snapMissing, err := collectPkg(context.Background(), missingFX)
	if err != nil {
		t.Fatalf("expected missing apt-mark/uname to be tolerated, got %v", err)
	}
	if len(snapMissing.ManualPackages) != 0 || snapMissing.RunningKernel != "" {
		t.Fatalf("expected empty manual packages and kernel, got %+v", snapMissing)
	}

	// Non-ENOENT error must fail closed.
	errFX := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/dpkg-query -W": "nginx\t1.30.0-1\tinstall ok installed\n",
			"/usr/bin/apt-get -s":    "",
		},
		errs: map[string]error{
			"/usr/bin/apt-mark showmanual": errors.New("permission denied"),
		},
	}
	if _, err := collectPkg(context.Background(), errFX); err == nil {
		t.Fatal("expected non-ENOENT apt-mark error to fail closed")
	}
}

func TestNginxAndCaddyInProcessSHA256NoFollow(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "app.conf")
	body := []byte("server { listen 80; }\n")
	if err := os.WriteFile(reg, body, 0o644); err != nil {
		t.Fatalf("write reg: %v", err)
	}
	sum := sha256.Sum256(body)
	wantHex := hex.EncodeToString(sum[:])

	link := filepath.Join(dir, "link.conf")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	// Nginx: hashes regular file in-process without invoking /usr/bin/sha256sum.
	nginxFX := &statusFakeExec{
		fakeExec: fakeExec{
			outputs: map[string]string{
				"/usr/bin/ls -1":   "app.conf\n",
				"/usr/bin/stat -c": "regular file|644|root|root|" + reg + "\n",
			},
		},
		statusRC: 0,
	}
	nxSnap, err := collectNginx(context.Background(), nginxFX, &Profile{
		Nginx: &NginxProfile{ConfDir: dir, ManagedFiles: []string{reg}},
	})
	if err != nil {
		t.Fatalf("collectNginx: %v", err)
	}
	if nxSnap.Files[reg].SHA256 != wantHex {
		t.Fatalf("nginx SHA256 = %q, want %q", nxSnap.Files[reg].SHA256, wantHex)
	}
	for _, call := range nginxFX.calls {
		if call[0] == "/usr/bin/sha256sum" {
			t.Fatalf("unexpected /usr/bin/sha256sum call in nginx: %v", call)
		}
	}

	// Nginx: even if stat lies and reports symlink as "regular file", O_NOFOLLOW rejects it!
	nginxSymFX := &statusFakeExec{
		fakeExec: fakeExec{
			outputs: map[string]string{
				"/usr/bin/ls -1":   "link.conf\n",
				"/usr/bin/stat -c": "regular file|644|root|root|" + link + "\n",
			},
		},
	}
	if _, err := collectNginx(context.Background(), nginxSymFX, &Profile{
		Nginx: &NginxProfile{ConfDir: dir, ManagedFiles: []string{link}},
	}); err == nil {
		t.Fatal("expected collectNginx in-process O_NOFOLLOW to reject symlink TOCTOU")
	}

	// Caddy: hashes regular file in-process without invoking /usr/bin/sha256sum.
	now := func() time.Time { return time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC) }
	caddyFX := &fakeStatusExec{
		runFunc: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "/usr/bin/stat" {
				return []byte("regular file|644|root|root|" + args[len(args)-1] + "\n"), nil
			}
			return nil, errors.New("unexpected call: " + name)
		},
	}
	cdSnap, err := collectCaddy(context.Background(), caddyFX, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{reg}},
	}, now)
	if err != nil {
		t.Fatalf("collectCaddy: %v", err)
	}
	if cdSnap.Files[reg].SHA256 != wantHex {
		t.Fatalf("caddy SHA256 = %q, want %q", cdSnap.Files[reg].SHA256, wantHex)
	}

	// Caddy: even if stat lies and reports symlink as "regular file", O_NOFOLLOW rejects it!
	if _, err := collectCaddy(context.Background(), caddyFX, &Profile{
		Caddy: &CaddyProfile{ManagedFiles: []string{link}},
	}, now); err == nil {
		t.Fatal("expected collectCaddy in-process O_NOFOLLOW to reject symlink TOCTOU")
	}
}
