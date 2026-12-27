package inventory

import (
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

func TestLoadInventoryAndTopology(t *testing.T) {
	dir := t.TempDir()
	hvPath := filepath.Join(dir, "db-01.yml")
	topoPath := filepath.Join(dir, "topology.yml")

	hvYAML := `
systemd_slices:
  - name: apis.slice
    cpu_weight: 300
    memory_high: 6G
    memory_max: 8G
    cpu_accounting: true
systemd_units:
  - name: hub-api.service
    slice: apis.slice
    memory_high: 768M
    memory_max: 1G
    tasks_max: 512
    timeout_stop_sec: 30s
    security_profile: strict-app
apt_repos:
  - name: pgdg
    types: deb
    uris: https://apt.postgresql.org/pub/repos/apt
    suites: trixie-pgdg
    components: main
    signed_by: /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
apt_pins:
  - name: pgdg-pgbouncer
    stanzas:
      - package: "*"
        pin: "origin apt.postgresql.org"
        pin_priority: 100
      - package: pgbouncer
        pin: "origin apt.postgresql.org"
        pin_priority: 900
declared_packages:
  - name: pgbouncer
    version: "1.26.2-1.pgdg13+1"
postgres_clusters:
  - name: main
    pg_version: 18
`
	topoYAML := `
host_topology_apply_live: false
host_topology:
  ports_baseline:
    lan_ips: ["10.10.0.10"]
    public:
      - port: 443
        addr: "0.0.0.0"
        process: "nginx"
    lan: []
    loopback:
      - port: 6379
        addr: "127.0.0.1"
        process: "redis-server"
  storage_baseline:
    fstab_mounts:
      - target: "/"
        source: "/dev/mapper/root"
        fstype: "xfs"
        options: "defaults"
    excluded_fstypes: ["tmpfs"]
    excluded_target_prefixes: ["/run/credentials/"]
    live_mounts:
      - target: "/"
        source: "/dev/mapper/root"
        fstype: "xfs"
        required_options: ["rw"]
    swap_devices:
      - name: "/dev/mapper/swap"
        type: "partition"
        min_size_gb: 29
    docker_volumes:
      - name: "app_data"
        driver: "local"
`
	if err := os.WriteFile(hvPath, []byte(hvYAML), 0o600); err != nil {
		t.Fatalf("write hv: %v", err)
	}
	if err := os.WriteFile(topoPath, []byte(topoYAML), 0o600); err != nil {
		t.Fatalf("write topo: %v", err)
	}

	inv, err := Load(LoadOptions{HostVarsPath: hvPath, HostTopologyPath: topoPath})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if inv.Host != "db-01" {
		t.Errorf("host = %q, want db-01", inv.Host)
	}
	if inv.Systemd == nil || len(inv.Systemd.Slices) != 1 || len(inv.Systemd.Units) != 1 {
		t.Fatalf("unexpected systemd target: %+v", inv.Systemd)
	}
	if inv.Pkg == nil || len(inv.Pkg.Repos) != 1 || len(inv.Pkg.Pins) != 1 || len(inv.Pkg.Packages) != 1 {
		t.Fatalf("unexpected pkg target: %+v", inv.Pkg)
	}
	if inv.HostTopology == nil || len(inv.HostTopology.Listeners) != 2 {
		t.Fatalf("unexpected host_topology target: %+v", inv.HostTopology)
	}
	if inv.Docker != nil {
		t.Errorf("expected nil docker section when absent")
	}

	// Refuse apply_live: true.
	unsafeTopo := filepath.Join(dir, "unsafe.yml")
	if err := os.WriteFile(unsafeTopo, []byte("host_topology_apply_live: true\nhost_topology: {}\n"), 0o600); err != nil {
		t.Fatalf("write unsafe topo: %v", err)
	}
	if _, err := Load(LoadOptions{HostTopologyPath: unsafeTopo}); err == nil {
		t.Errorf("expected host_topology_apply_live: true to fail")
	}
}

func TestLoadMultiSchemaDockerAndDeclaredPackagesMap(t *testing.T) {
	dir := t.TempDir()

	// 1. container_caps schema with extra metadata keys (tier/section/note).
	capsPath := filepath.Join(dir, "caps.yml")
	capsYAML := `
container_caps:
  app-1:
    memory: 512m
    memory_swap: 768m
    pids_limit: 128
    tier: dev-apps
    section: uncapped_memory
    note: "baseline cap"
`
	if err := os.WriteFile(capsPath, []byte(capsYAML), 0o600); err != nil {
		t.Fatalf("write caps: %v", err)
	}
	invCaps, err := Load(LoadOptions{DockerPath: capsPath})
	if err != nil {
		t.Fatalf("Load caps: %v", err)
	}
	if invCaps.Docker == nil || len(invCaps.Docker.Containers) != 1 {
		t.Fatalf("unexpected caps docker target: %+v", invCaps.Docker)
	}
	c := invCaps.Docker.Containers[0]
	if c.Name != "app-1" || c.MemoryBytes != 512*1024*1024 || c.MemorySwapBytes == nil || *c.MemorySwapBytes != 768*1024*1024 || c.PidsLimit == nil || *c.PidsLimit != 128 {
		t.Fatalf("unexpected parsed container cap: %+v", c)
	}

	// 2. expected_containers + map-form declared_packages schema.
	prodPath := filepath.Join(dir, "prod-01.yml")
	prodYAML := `
declared_packages:
  docker-ce: "5:29.10.2-1~debian.13~trixie"
  containerd.io: "2.4.3-1~debian.13~trixie"
expected_containers:
  postgres:
    container_name: app-postgres-1
    expected_stop_grace_seconds: 60
    expected_slice: data.slice
    expected_pids_limit: 256
    expected_oom_score_adj: -800
    unknown_extra_meta: ignored
  caddy:
    container_name: caddy
    expected_mem_limit_bytes: 1073741824
    expected_slice: edge.slice
    expected_pids_limit: 512
    expected_stop_grace_seconds: 30
    require_digest_pin: true
  web:
    container_name: app-web-1
    expected_healthcheck_substring: "/api/livez"
`
	if err := os.WriteFile(prodPath, []byte(prodYAML), 0o600); err != nil {
		t.Fatalf("write prod: %v", err)
	}
	invProd, err := Load(LoadOptions{HostVarsPath: prodPath})
	if err != nil {
		t.Fatalf("Load prod: %v", err)
	}
	if invProd.Pkg == nil || len(invProd.Pkg.Packages) != 2 || invProd.Pkg.Packages[0].Name != "containerd.io" {
		t.Fatalf("unexpected map-form declared_packages: %+v", invProd.Pkg)
	}
	if invProd.Docker == nil || len(invProd.Docker.Containers) != 3 {
		t.Fatalf("unexpected expected_containers: %+v", invProd.Docker)
	}
	if invProd.Docker.Containers[0].Name != "app-postgres-1" || invProd.Docker.Containers[0].OomScoreAdj == nil || *invProd.Docker.Containers[0].OomScoreAdj != -800 {
		t.Fatalf("unexpected postgres entry: %+v", invProd.Docker.Containers[0])
	}
	if !invProd.Docker.Containers[1].RequireHealthcheck {
		t.Fatalf("expected healthcheck presence flag for web container: %+v", invProd.Docker.Containers[1])
	}
	if !invProd.Docker.Containers[2].RequireDigestPin || invProd.Docker.Containers[2].MemoryBytes != 1073741824 {
		t.Fatalf("unexpected caddy entry: %+v", invProd.Docker.Containers[2])
	}

	// 3. Invalid byte size in container_caps fails.
	badBytes := filepath.Join(dir, "bad-bytes.yml")
	if err := os.WriteFile(badBytes, []byte("container_caps:\n  app-1:\n    memory: 512x\n"), 0o600); err != nil {
		t.Fatalf("write bad bytes: %v", err)
	}
	if _, err := Load(LoadOptions{DockerPath: badBytes}); err == nil {
		t.Fatalf("expected invalid memory byte string to fail")
	}

	// 4. Conflicting duplicate container definition across docker + container_caps fails.
	conflictPath := filepath.Join(dir, "conflict.yml")
	conflictYAML := `
docker:
  containers:
    - name: app-1
      memory_bytes: 268435456
container_caps:
  /app-1:
    memory: 512m
`
	if err := os.WriteFile(conflictPath, []byte(conflictYAML), 0o600); err != nil {
		t.Fatalf("write conflict: %v", err)
	}
	if _, err := Load(LoadOptions{DockerPath: conflictPath}); err == nil {
		t.Fatalf("expected conflicting duplicate container name to fail")
	}
}

func TestLoadWave2BDomains(t *testing.T) {
	dir := t.TempDir()
	hvPath := filepath.Join(dir, "db-01.yml")
	hvYAML := `
postgres_clusters:
  - name: main
    pg_version: 18
    port: 5432
    service_name: postgresql@18-main.service
    data_directory: /var/lib/postgresql/18/main
    conf_dropins:
      - filename: 50-prod.conf
        settings:
          shared_buffers: 16GB
          synchronous_commit: true
          checkpoint_completion_target: 0.9
    hba_rules:
      - {type: local, database: all, user: postgres, method: peer}
      - {type: hostssl, database: app_db, user: app_rw, address: 192.0.2.10/32, method: scram-sha-256}
    role_configs:
      app_ro:
        default_transaction_read_only: "on"
      postgres: {}
    forbidden_role_grants: [pg_write_all_data]
    expected_role_grants:
      pg_read_all_data: [app_ro]
pgbouncer_config:
  etc_dir: /etc/pgbouncer
  owner: postgres
  group: postgres
  mode: "0640"
  userlist_mode: "0600"
  tls_dir: /etc/pgbouncer/tls
  tls_dir_mode: "0700"
  tls_file_mode: "0600"
  tls_files: [/etc/pgbouncer/tls/ca.crt, /etc/pgbouncer/tls/server.crt, /etc/pgbouncer/tls/server.key]
  userlist_sops_file: secrets/db-01-pgbouncer-userlist.sops.yaml
  userlist_expected_count: 1
  userlist_expected_roles: [pgbouncer_auth]
  fd_limit_soft: 1024
  databases:
    - {name: app_db, host: 127.0.0.1, port: 5432, dbname: app_db, pool_size: 20, max_db_connections: 24, reserve_pool_size: 4}
  settings:
    auth_type: hba
    client_tls_sslmode: require
    max_client_conn: 700
    log_connections: true
  hba_rules:
    - {type: local, database: pgbouncer, user: postgres, method: peer}
nginx_config:
  conf_dir: /etc/nginx/conf.d
  main_config: /etc/nginx/nginx.conf
  managed_files:
    - {src: nginx.conf, dest: /etc/nginx/nginx.conf, owner: root, group: root, mode: "0600"}
  external_secret_files:
    - {path: /etc/nginx/conf.d/push.inc, owner: root, group: www-data, mode: "0640", reason: "Stat-only secret file."}
  ignored_secret_patterns: ["*.htpasswd", "tls/*", "backup-*"]
`
	if err := os.WriteFile(hvPath, []byte(hvYAML), 0o600); err != nil {
		t.Fatalf("write hv: %v", err)
	}
	inv, err := Load(LoadOptions{HostVarsPath: hvPath})
	if err != nil {
		t.Fatalf("Load wave2b: %v", err)
	}
	if inv.Postgres == nil || len(inv.Postgres.Clusters) != 1 || inv.Postgres.Clusters[0].ConfDropins[0].Settings["checkpoint_completion_target"] != "0.9" {
		t.Fatalf("unexpected postgres target: %+v", inv.Postgres)
	}
	if inv.PgBouncer == nil || inv.PgBouncer.Settings["log_connections"] != "1" || len(inv.PgBouncer.Databases) != 1 {
		t.Fatalf("unexpected pgbouncer target: %+v", inv.PgBouncer)
	}
	if inv.Nginx == nil || len(inv.Nginx.ManagedFiles) != 1 || len(inv.Nginx.ExternalSecretFiles) != 1 {
		t.Fatalf("unexpected nginx target: %+v", inv.Nginx)
	}
}

func TestLoadServerConfigsSafetyAndCaddy(t *testing.T) {
	dir := t.TempDir()
	scPath := filepath.Join(dir, "sc.yml")
	scYAML := `
server_configs_apply_live: false
server_configs_reload_services: false
server_configs:
  redis:
    conf_path: /etc/redis/app.conf
    owner: root
    group: redis
    mode: "0640"
    manage_mode: audit_only
    settings:
      bind: "127.0.0.1"
    acl_rules_redacted:
      - "user default on ><REDACTED> ~*"
  ufw:
    manage_mode: audit_only
    expected_status: active
    rules:
      - {to: "443/tcp", action: "ALLOW IN", from: "Anywhere"}
  airflow:
    manage_mode: audit_only
    env_path: /opt/airflow/airflow.env
    db_port: 5432
    db_name: airflow
    non_secret_env:
      AIRFLOW__CORE__EXECUTOR: LocalExecutor
    pools:
      default_pool: 4
`
	if err := os.WriteFile(scPath, []byte(scYAML), 0o600); err != nil {
		t.Fatalf("write sc: %v", err)
	}
	inv, err := Load(LoadOptions{ServerConfigsPath: scPath})
	if err != nil {
		t.Fatalf("Load server_configs: %v", err)
	}
	if inv.ServerConfigs == nil || inv.ServerConfigs.Redis == nil || inv.ServerConfigs.UFW == nil || inv.ServerConfigs.Airflow == nil {
		t.Fatalf("unexpected server_configs target: %+v", inv.ServerConfigs)
	}

	// Reject server_configs_apply_live: true
	applyPath := filepath.Join(dir, "sc-apply.yml")
	if err := os.WriteFile(applyPath, []byte("server_configs_apply_live: true\nserver_configs: {}\n"), 0o600); err != nil {
		t.Fatalf("write apply: %v", err)
	}
	if _, err := Load(LoadOptions{ServerConfigsPath: applyPath}); err == nil {
		t.Fatal("expected server_configs_apply_live: true to fail Load")
	}

	// Reject server_configs_reload_services: true
	reloadPath := filepath.Join(dir, "sc-reload.yml")
	if err := os.WriteFile(reloadPath, []byte("server_configs_reload_services: true\nserver_configs: {}\n"), 0o600); err != nil {
		t.Fatalf("write reload: %v", err)
	}
	if _, err := Load(LoadOptions{ServerConfigsPath: reloadPath}); err == nil {
		t.Fatal("expected server_configs_reload_services: true to fail Load")
	}

	// Forbidden key anywhere in YAML (incl. whitespace padding and hyphen/underscore variants) is surfaced via ForbiddenKeys without storing the secret value.
	badKeyPath := filepath.Join(dir, "sc-secret.yml")
	if err := os.WriteFile(badKeyPath, []byte("server_configs:\n  custom_block:\n    \" requirepass \": \"DO_NOT_STORE_ME\"\n    api-key: \"DO_NOT_STORE_ME_2\"\n"), 0o600); err != nil {
		t.Fatalf("write bad key: %v", err)
	}
	badInv, err := Load(LoadOptions{ServerConfigsPath: badKeyPath})
	if err != nil {
		t.Fatalf("Load badKeyPath should return target with ForbiddenKeys for exit 2 validation: %v", err)
	}
	if len(badInv.ServerConfigs.ForbiddenKeys) != 2 ||
		badInv.ServerConfigs.ForbiddenKeys[0] != "server_configs.custom_block.requirepass" ||
		badInv.ServerConfigs.ForbiddenKeys[1] != "server_configs.custom_block.api-key" {
		t.Fatalf("expected trimmed ForbiddenKeys, got %v", badInv.ServerConfigs.ForbiddenKeys)
	}

	// Caddy config loading
	cdPath := filepath.Join(dir, "edge.yml")
	cdYAML := `
caddy_config:
  conf_dir: /srv/caddy
  main_config: /srv/caddy/Caddyfile
  managed_files:
    - {dest: /srv/caddy/Caddyfile, owner: root, group: root, mode: "0644"}
  tls_certs:
    - {path: /etc/ssl/certs/edge.crt, warn_days: 14}
`
	if err := os.WriteFile(cdPath, []byte(cdYAML), 0o600); err != nil {
		t.Fatalf("write edge: %v", err)
	}
	cdInv, err := Load(LoadOptions{HostVarsPath: cdPath})
	if err != nil {
		t.Fatalf("Load caddy: %v", err)
	}
	if cdInv.Caddy == nil || len(cdInv.Caddy.ManagedFiles) != 1 || len(cdInv.Caddy.TLSCerts) != 1 {
		t.Fatalf("unexpected caddy target: %+v", cdInv.Caddy)
	}
}

func TestLoadHostTopologyMultiSchema(t *testing.T) {
	dir := t.TempDir()
	topoPath := filepath.Join(dir, "topo-multi.yml")
	topoYAML := `
host_topology_apply_live: false
host_topology:
  declared_packages:
    docker-ce: "29.10"
  manual_packages:
    - curl
  nftables_baseline:
    table: "inet host_firewall"
    chain: "input"
    chain_type: "filter"
    hook: "input"
    priority: "filter"
    policy: "drop"
    rules:
      - 'iifname "lo" accept'
      - "tcp dport 22 accept"
      - "ip saddr { 192.0.2.10, 192.0.2.11 } tcp dport 10050 accept"
  expected_containers:
    web: {}
  ports_baseline:
    lan_ips: ["172.17.0.1"]
    loopback:
      - { bind_addr: "127.0.0.53%lo", port: 53, expected_process: "systemd-resolve", owner: "systemd-resolved.service" }
      - { addr: "127.0.0.1", bind_addr: "127.0.0.1", port: 8080, process: "app", expected_process: "app" }
    lan: []
    wildcard:
      - { bind_addr: "0.0.0.0", port: 22, expected_process: "sshd" }
      - { bind_addr: "::", port: 22, expected_process: "sshd" }
      - { bind_addr: "*", port: 443, expected_process: "caddy" }
  storage_baseline:
    fstab_mounts:
      - { target: "/", source: "LABEL=root", fstype: "ext4", options: "defaults" }
    live_mounts:
      - { target: "/", source: "/dev/sda1", fstype: "ext4", required_options: ["rw"] }
    swap_devices:
      - { name: "/swapfile", type: "file", min_size_gib: 3.95, nominal_size_gib: 4.0 }
      - { name: "/swapfile2", type: "file", min_size_gb: 8, min_size_gib: 8.0 }
    docker_volumes:
      - { name: "v_active", driver: "local", lifecycle: "active", owner_container: "app" }
      - { name: "v_rollback", driver: "local", lifecycle: "rollback_retained", owner_container: "old", anonymous: true, retain_until: "2027-01-02" }
      - { name: "v_unmounted", driver: "local", lifecycle: "unmounted_review", owner_container: null }
`
	if err := os.WriteFile(topoPath, []byte(topoYAML), 0o600); err != nil {
		t.Fatalf("write topo: %v", err)
	}
	inv, err := Load(LoadOptions{HostTopologyPath: topoPath})
	if err != nil {
		t.Fatalf("Load multi-schema topology: %v", err)
	}
	if issues := domain.ValidateHostTopology(inv.HostTopology); len(issues) != 0 {
		t.Fatalf("ValidateHostTopology issues: %v", issues)
	}
	if inv.HostTopology.Nftables == nil || inv.HostTopology.Nftables.Table != "inet host_firewall" || inv.HostTopology.Nftables.Policy != "drop" || len(inv.HostTopology.Nftables.Rules) != 3 {
		t.Fatalf("unexpected nftables target: %+v", inv.HostTopology.Nftables)
	}
	if len(inv.HostTopology.Listeners) != 5 {
		t.Fatalf("expected 5 listeners, got %d", len(inv.HostTopology.Listeners))
	}
	if inv.HostTopology.Listeners[0].Scope != domain.ScopeWildcard || inv.HostTopology.Listeners[0].Addr != "0.0.0.0" {
		t.Fatalf("unexpected first listener: %+v", inv.HostTopology.Listeners[0])
	}
	const wantBytes int64 = 4241280204 // int64(3.95 * 1024^3)
	if inv.HostTopology.SwapDevices[0].MinSizeBytes != wantBytes || inv.HostTopology.SwapDevices[0].NominalSizeGiB != 4.0 {
		t.Fatalf("unexpected swap[0]: %+v", inv.HostTopology.SwapDevices[0])
	}
	if inv.HostTopology.DockerVolumes[1].Anonymous == nil || !*inv.HostTopology.DockerVolumes[1].Anonymous {
		t.Fatalf("expected anonymous=true on rollback volume: %+v", inv.HostTopology.DockerVolumes[1])
	}
	if inv.HostTopology.DockerVolumes[2].OwnerContainer != "" || inv.HostTopology.DockerVolumes[2].Lifecycle != domain.VolumeLifecycleUnmountedReview {
		t.Fatalf("unexpected unmounted volume: %+v", inv.HostTopology.DockerVolumes[2])
	}

	// Conflicting addr/bind_addr, process/expected_process, and min_size_gb/min_size_gib must error.
	conflicts := []struct {
		name string
		body string
	}{
		{
			name: "addr_conflict",
			body: "host_topology:\n  ports_baseline:\n    loopback:\n      - { addr: \"127.0.0.1\", bind_addr: \"127.0.0.2\", port: 80, process: \"app\" }\n",
		},
		{
			name: "process_conflict",
			body: "host_topology:\n  ports_baseline:\n    loopback:\n      - { addr: \"127.0.0.1\", port: 80, process: \"nginx\", expected_process: \"caddy\" }\n",
		},
		{
			name: "swap_size_conflict",
			body: "host_topology:\n  storage_baseline:\n    swap_devices:\n      - { name: \"/swapfile\", type: \"file\", min_size_gb: 4, min_size_gib: 3.95 }\n",
		},
	}
	for _, tc := range conflicts {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(dir, tc.name+".yml")
			if err := os.WriteFile(p, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write %s: %v", tc.name, err)
			}
			if _, err := Load(LoadOptions{HostTopologyPath: p}); err == nil {
				t.Fatalf("expected Load to reject %s", tc.name)
			}
		})
	}

	// Negative/NaN min_size_gib and invalid lifecycle survive Load so ValidateHostTopology exits 2.
	invalidPath := filepath.Join(dir, "invalid-policy.yml")
	invalidYAML := `
host_topology:
  storage_baseline:
    fstab_mounts:
      - { target: "/", source: "LABEL=root", fstype: "ext4", options: "defaults" }
    live_mounts:
      - { target: "/", source: "/dev/sda1", fstype: "ext4" }
    swap_devices:
      - { name: "/s1", type: "file", min_size_gib: -1 }
      - { name: "/s2", type: "file", min_size_gib: .nan }
    docker_volumes:
      - { name: "v1", driver: "local", lifecycle: "bogus" }
`
	if err := os.WriteFile(invalidPath, []byte(invalidYAML), 0o600); err != nil {
		t.Fatalf("write invalid policy: %v", err)
	}
	badInv, err := Load(LoadOptions{HostTopologyPath: invalidPath})
	if err != nil {
		t.Fatalf("Load invalid policy should defer to ValidateHostTopology: %v", err)
	}
	if !math.IsNaN(badInv.HostTopology.SwapDevices[1].MinSizeGiB) {
		t.Fatalf("expected NaN preserved for validation, got %v", badInv.HostTopology.SwapDevices[1].MinSizeGiB)
	}
	if issues := domain.ValidateHostTopology(badInv.HostTopology); len(issues) < 3 {
		t.Fatalf("expected >= 3 validation issues, got %v", issues)
	}

	// Policy accept in nftables_baseline survives Load so ValidateHostTopology exits 2.
	badNftPath := filepath.Join(dir, "bad-nft.yml")
	badNftYAML := `
host_topology:
  nftables_baseline:
    table: "inet host_firewall"
    chain: "input"
    chain_type: "filter"
    hook: "input"
    priority: "filter"
    policy: "accept"
    rules:
      - 'iifname "lo" accept'
  storage_baseline:
    fstab_mounts:
      - { target: "/", source: "LABEL=root", fstype: "ext4", options: "defaults" }
    live_mounts:
      - { target: "/", source: "/dev/sda1", fstype: "ext4" }
`
	if err := os.WriteFile(badNftPath, []byte(badNftYAML), 0o600); err != nil {
		t.Fatalf("write bad nft: %v", err)
	}
	badNftInv, err := Load(LoadOptions{HostTopologyPath: badNftPath})
	if err != nil {
		t.Fatalf("Load bad nft policy should defer to ValidateHostTopology: %v", err)
	}
	if issues := domain.ValidateHostTopology(badNftInv.HostTopology); len(issues) != 1 || issues[0].Target != "nftables_baseline.policy" {
		t.Fatalf("expected single nftables_baseline.policy issue, got %v", issues)
	}
}

func TestLoadFilesSection(t *testing.T) {
	dir := t.TempDir()
	sha := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	invYAML := `
files:
  audited_files:
    - path: /etc/app/settings.json
      owner: root
      group: root
      mode: "0640"
      expected_sha256: ` + sha + `
      expected_json:
        nested:
          enabled: true
        retries: 3
    - path: /etc/app/app.ini
      expected_ini:
        mode: prod
  absent_paths:
    - /etc/app/shadow.conf
  declared_binaries:
    - path: /usr/local/bin/appctl
      owner: root
      group: root
      mode: "0755"
      expected_sha256: ` + sha + `
      version_args: ["--version"]
      expected_version_substring: "appctl 2."
  backup_freshness:
    - name: nightly
      dir: /var/backups/app
      glob: "*.tar.zst"
      max_age_hours: 26
      require_sha256_sidecar: true
`
	invPath := filepath.Join(dir, "files-host.yml")
	if err := os.WriteFile(invPath, []byte(invYAML), 0o600); err != nil {
		t.Fatalf("write inv: %v", err)
	}
	inv, err := Load(LoadOptions{HostVarsPath: invPath})
	if err != nil {
		t.Fatalf("Load files section: %v", err)
	}
	if inv.Files == nil {
		t.Fatalf("expected inv.Files populated")
	}
	if len(inv.Files.AuditedFiles) != 2 || len(inv.Files.AbsentPaths) != 1 || len(inv.Files.DeclaredBinaries) != 1 || len(inv.Files.BackupFreshness) != 1 {
		t.Fatalf("unexpected inv.Files counts: %+v", inv.Files)
	}
	nested, ok := inv.Files.AuditedFiles[0].ExpectedJSON["nested"].(map[string]any)
	if !ok || nested["enabled"] != true {
		t.Fatalf("expected normalized nested expected_json, got %#v", inv.Files.AuditedFiles[0].ExpectedJSON)
	}
	if issues := domain.ValidateFiles(inv.Files); len(issues) != 0 {
		t.Fatalf("unexpected ValidateFiles issues: %v", issues)
	}
}
