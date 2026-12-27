// Package inventory loads declarative host and topology YAML files into domain target structs.
package inventory

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

// LoadOptions specifies input YAML paths for building a TargetInventory.
type LoadOptions struct {
	HostVarsPath      string
	HostTopologyPath  string
	DockerPath        string
	ServerConfigsPath string
}

type rawHostVars struct {
	SystemdSlices             []rawSystemdSlice               `yaml:"systemd_slices"`
	SystemdUnits              []rawSystemdUnit                `yaml:"systemd_units"`
	AptRepos                  []rawAptRepo                    `yaml:"apt_repos"`
	AptPins                   []rawAptPin                     `yaml:"apt_pins"`
	DeclaredPackages          rawDeclaredPackages             `yaml:"declared_packages"`
	ManualPackages            []string                        `yaml:"manual_packages"`
	KernelWaiver              *rawKernelWaiver                `yaml:"kernel_waiver"`
	MaxPendingSecurityUpdates *int                            `yaml:"max_pending_security_updates"`
	Docker                    *rawDockerSection               `yaml:"docker"`
	ContainerCaps             map[string]rawContainerCap      `yaml:"container_caps"`
	ExpectedContainers        map[string]rawExpectedContainer `yaml:"expected_containers"`
	PostgresClusters          []rawPostgresCluster            `yaml:"postgres_clusters"`
	PgBouncerConfig           *rawPgBouncerConfig             `yaml:"pgbouncer_config"`
	NginxConfig               *rawNginxConfig                 `yaml:"nginx_config"`
	CaddyConfig               *rawCaddyConfig                 `yaml:"caddy_config"`
	Files                     *rawFilesConfig                 `yaml:"files"`
	DriftIgnores              []rawIgnoreRule                 `yaml:"drift_ignores"`
}

type rawFilesConfig struct {
	AuditedFiles     []rawAuditedFileTarget     `yaml:"audited_files"`
	AbsentPaths      []string                   `yaml:"absent_paths"`
	DeclaredBinaries []rawDeclaredBinaryTarget  `yaml:"declared_binaries"`
	BackupFreshness  []rawBackupFreshnessTarget `yaml:"backup_freshness"`
}

type rawAuditedFileTarget struct {
	Path           string            `yaml:"path"`
	Owner          string            `yaml:"owner"`
	Group          string            `yaml:"group"`
	Mode           string            `yaml:"mode"`
	PresenceOnly   bool              `yaml:"presence_only"`
	ExpectedSHA256 string            `yaml:"expected_sha256"`
	ExpectedJSON   map[string]any    `yaml:"expected_json"`
	ExpectedINI    map[string]string `yaml:"expected_ini"`
}

type rawDeclaredBinaryTarget struct {
	Path                     string   `yaml:"path"`
	Owner                    string   `yaml:"owner"`
	Group                    string   `yaml:"group"`
	Mode                     string   `yaml:"mode"`
	ExpectedSHA256           string   `yaml:"expected_sha256"`
	VersionArgs              []string `yaml:"version_args"`
	ExpectedVersionSubstring string   `yaml:"expected_version_substring"`
}

type rawBackupFreshnessTarget struct {
	Name                 string  `yaml:"name"`
	Dir                  string  `yaml:"dir"`
	Glob                 string  `yaml:"glob"`
	MaxAgeHours          float64 `yaml:"max_age_hours"`
	RequireSHA256Sidecar bool    `yaml:"require_sha256_sidecar"`
}

type rawCaddyConfig struct {
	ConfDir      string               `yaml:"conf_dir"`
	MainConfig   string               `yaml:"main_config"`
	ManagedFiles []rawCaddyFileTarget `yaml:"managed_files"`
	ValidateCmd  []string             `yaml:"validate_cmd"`
	TLSCerts     []rawTLSCertTarget   `yaml:"tls_certs"`
}

type rawCaddyFileTarget struct {
	Dest           string `yaml:"dest"`
	Owner          string `yaml:"owner"`
	Group          string `yaml:"group"`
	Mode           string `yaml:"mode"`
	ExpectedSHA256 string `yaml:"expected_sha256"`
}

type rawTLSCertTarget struct {
	Path     string `yaml:"path"`
	WarnDays int    `yaml:"warn_days"`
}

type rawServerConfigsFile struct {
	ServerConfigsApplyLive      bool              `yaml:"server_configs_apply_live"`
	ServerConfigsReloadServices bool              `yaml:"server_configs_reload_services"`
	ServerConfigs               *rawServerConfigs `yaml:"server_configs"`
}

type rawServerConfigs struct {
	Redis      *rawSCRedis      `yaml:"redis"`
	PgBackRest *rawSCPgBackRest `yaml:"pgbackrest"`
	Prometheus *rawSCPrometheus `yaml:"prometheus"`
	Vector     *rawSCVector     `yaml:"vector"`
	Sysctl     *rawSCSysctl     `yaml:"sysctl"`
	Logrotate  *rawSCLogrotate  `yaml:"logrotate"`
	UFW        *rawSCUFW        `yaml:"ufw"`
	Airflow    *rawSCAirflow    `yaml:"airflow"`
}

type rawSCRedis struct {
	ConfPath         string            `yaml:"conf_path"`
	Owner            string            `yaml:"owner"`
	Group            string            `yaml:"group"`
	Mode             string            `yaml:"mode"`
	ManageMode       string            `yaml:"manage_mode"`
	Settings         map[string]string `yaml:"settings"`
	ACLRulesRedacted []string          `yaml:"acl_rules_redacted"`
}

type rawSCPgBackRest struct {
	Dir            string                     `yaml:"dir"`
	ManagedFiles   []rawSCPgBackRestFileEntry `yaml:"managed_files"`
	AuditOnlyFiles []rawSCPgBackRestFileEntry `yaml:"audit_only_files"`
}

type rawSCPgBackRestFileEntry struct {
	Filename   string                       `yaml:"filename"`
	Owner      string                       `yaml:"owner"`
	Group      string                       `yaml:"group"`
	Mode       string                       `yaml:"mode"`
	ManageMode string                       `yaml:"manage_mode"`
	Reason     string                       `yaml:"reason"`
	Sections   map[string]map[string]string `yaml:"sections"`
}

type rawSCPrometheus struct {
	Dir                 string                    `yaml:"dir"`
	HubConfigPath       string                    `yaml:"hub_config_path"`
	Owner               string                    `yaml:"owner"`
	Group               string                    `yaml:"group"`
	Mode                string                    `yaml:"mode"`
	ExternalSecretFiles []rawStatOnlyFile         `yaml:"external_secret_files"`
	IgnoredDirEntries   []string                  `yaml:"ignored_dir_entries"`
	Config              map[string]any            `yaml:"config"`
	Defaults            []rawSCPrometheusDefaults `yaml:"defaults"`
}

type rawSCPrometheusDefaults struct {
	Name       string            `yaml:"name"`
	Owner      string            `yaml:"owner"`
	Group      string            `yaml:"group"`
	Mode       string            `yaml:"mode"`
	ManageMode string            `yaml:"manage_mode"`
	Comment    string            `yaml:"comment"`
	Env        map[string]string `yaml:"env"`
}

type rawSCVector struct {
	ConfigPath string         `yaml:"config_path"`
	Owner      string         `yaml:"owner"`
	Group      string         `yaml:"group"`
	Mode       string         `yaml:"mode"`
	ManageMode string         `yaml:"manage_mode"`
	Config     map[string]any `yaml:"config"`
}

type rawSCSysctl struct {
	Dir               string                 `yaml:"dir"`
	IgnoredDirEntries []string               `yaml:"ignored_dir_entries"`
	ManagedFiles      []rawSCSysctlFileEntry `yaml:"managed_files"`
}

type rawSCSysctlFileEntry struct {
	Filename string            `yaml:"filename"`
	Owner    string            `yaml:"owner"`
	Group    string            `yaml:"group"`
	Mode     string            `yaml:"mode"`
	Comment  string            `yaml:"comment"`
	Settings map[string]string `yaml:"settings"`
}

type rawSCLogrotate struct {
	Dir          string                    `yaml:"dir"`
	ManagedFiles []rawSCLogrotateFileEntry `yaml:"managed_files"`
}

type rawSCLogrotateFileEntry struct {
	Name    string `yaml:"name"`
	Owner   string `yaml:"owner"`
	Group   string `yaml:"group"`
	Mode    string `yaml:"mode"`
	Content string `yaml:"content"`
}

type rawSCUFW struct {
	ManageMode     string            `yaml:"manage_mode"`
	ExpectedStatus string            `yaml:"expected_status"`
	Rules          []rawSCUFWRuleEnt `yaml:"rules"`
}

type rawSCUFWRuleEnt struct {
	To     string `yaml:"to"`
	Action string `yaml:"action"`
	From   string `yaml:"from"`
}

type rawSCAirflow struct {
	ManageMode   string            `yaml:"manage_mode"`
	EnvPath      string            `yaml:"env_path"`
	DBPort       int               `yaml:"db_port"`
	DBName       string            `yaml:"db_name"`
	NonSecretEnv map[string]string `yaml:"non_secret_env"`
	Pools        map[string]int    `yaml:"pools"`
}

type rawPostgresCluster struct {
	Name                   string                    `yaml:"name"`
	PGVersion              int                       `yaml:"pg_version"`
	Port                   int                       `yaml:"port"`
	ServiceName            string                    `yaml:"service_name"`
	DataDirectory          string                    `yaml:"data_directory"`
	Description            string                    `yaml:"description"`
	ConfDropins            []rawPGConfDropin         `yaml:"conf_dropins"`
	HBARules               []rawPGHBARule            `yaml:"hba_rules"`
	ExpectedSuperusers     []string                  `yaml:"expected_superusers"`
	ExpectedRoles          []rawPGRoleTarget         `yaml:"expected_roles"`
	RoleConfigs            map[string]map[string]any `yaml:"role_configs"`
	ForbiddenRoleGrants    []string                  `yaml:"forbidden_role_grants"`
	AllowedRoleGrants      map[string][]string       `yaml:"allowed_role_grants"`
	ExpectedRoleGrants     map[string][]string       `yaml:"expected_role_grants"`
	ManagedAutoConfAllowed bool                      `yaml:"managed_auto_conf_allowed"`
}

type rawPGConfDropin struct {
	Filename string         `yaml:"filename"`
	Comment  string         `yaml:"comment"`
	Settings map[string]any `yaml:"settings"`
}

type rawPGHBARule struct {
	Type     string `yaml:"type"`
	Database string `yaml:"database"`
	User     string `yaml:"user"`
	Address  string `yaml:"address"`
	Method   string `yaml:"method"`
	Comment  string `yaml:"comment"`
}

type rawPGRoleTarget struct {
	Name      string         `yaml:"name"`
	Superuser *bool          `yaml:"superuser"`
	Config    map[string]any `yaml:"config"`
	MemberOf  []string       `yaml:"member_of"`
}

type rawPgBouncerConfig struct {
	Description            string                `yaml:"description"`
	EtcDir                 string                `yaml:"etc_dir"`
	Owner                  string                `yaml:"owner"`
	Group                  string                `yaml:"group"`
	Mode                   string                `yaml:"mode"`
	UserlistMode           string                `yaml:"userlist_mode"`
	TLSDir                 string                `yaml:"tls_dir"`
	TLSDirMode             string                `yaml:"tls_dir_mode"`
	TLSFileMode            string                `yaml:"tls_file_mode"`
	TLSFiles               []string              `yaml:"tls_files"`
	UserlistSopsFile       string                `yaml:"userlist_sops_file"`
	UserlistExpectedCount  *int                  `yaml:"userlist_expected_count"`
	UserlistExpectedRoles  []string              `yaml:"userlist_expected_roles"`
	ExpectedUserlistSHA256 string                `yaml:"expected_userlist_sha256"`
	FDLimitSoft            *int                  `yaml:"fd_limit_soft"`
	Databases              []rawPgBouncerDB      `yaml:"databases"`
	Settings               map[string]any        `yaml:"settings"`
	HBARules               []rawPgBouncerHBARule `yaml:"hba_rules"`
}

type rawPgBouncerDB struct {
	Name             string `yaml:"name"`
	Host             string `yaml:"host"`
	Port             int    `yaml:"port"`
	DBName           string `yaml:"dbname"`
	PoolSize         int    `yaml:"pool_size"`
	MaxDBConnections int    `yaml:"max_db_connections"`
	ReservePoolSize  int    `yaml:"reserve_pool_size"`
	PoolMode         string `yaml:"pool_mode"`
	Comment          string `yaml:"comment"`
}

type rawPgBouncerHBARule struct {
	Type     string `yaml:"type"`
	Database string `yaml:"database"`
	User     string `yaml:"user"`
	Address  string `yaml:"address"`
	Method   string `yaml:"method"`
	Comment  string `yaml:"comment"`
}

type rawNginxConfig struct {
	ConfDir               string               `yaml:"conf_dir"`
	MainConfig            string               `yaml:"main_config"`
	ManagedFiles          []rawNginxFileTarget `yaml:"managed_files"`
	ExternalSecretFiles   []rawStatOnlyFile    `yaml:"external_secret_files"`
	IgnoredEntries        []string             `yaml:"ignored_entries"`
	IgnoredSecretPatterns []string             `yaml:"ignored_secret_patterns"`
}

type rawNginxFileTarget struct {
	Src            string `yaml:"src"`
	Dest           string `yaml:"dest"`
	Owner          string `yaml:"owner"`
	Group          string `yaml:"group"`
	Mode           string `yaml:"mode"`
	ExpectedSHA256 string `yaml:"expected_sha256"`
}

type rawStatOnlyFile struct {
	Path   string `yaml:"path"`
	Owner  string `yaml:"owner"`
	Group  string `yaml:"group"`
	Mode   string `yaml:"mode"`
	Reason string `yaml:"reason"`
}

// rawDeclaredPackages supports both the list-of-objects schema and the map[name]version schema.
type rawDeclaredPackages []rawDeclaredPackage

func (r *rawDeclaredPackages) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.SequenceNode:
		var list []rawDeclaredPackage
		if err := value.Decode(&list); err != nil {
			return err
		}
		*r = list
		return nil
	case yaml.MappingNode:
		var m map[string]string
		if err := value.Decode(&m); err != nil {
			return err
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		list := make([]rawDeclaredPackage, 0, len(keys))
		for _, k := range keys {
			list = append(list, rawDeclaredPackage{Name: k, Version: m[k]})
		}
		*r = list
		return nil
	default:
		return fmt.Errorf("declared_packages must be a sequence or mapping")
	}
}

type rawIgnoreRule struct {
	Key     string `yaml:"key"`
	Field   string `yaml:"field"`
	Reason  string `yaml:"reason"`
	Expires string `yaml:"expires"`
}

type rawSystemdSlice struct {
	Name             string `yaml:"name"`
	CPUWeight        int    `yaml:"cpu_weight"`
	IOWeight         int    `yaml:"io_weight"`
	MemoryLow        string `yaml:"memory_low"`
	MemoryHigh       string `yaml:"memory_high"`
	MemoryMax        string `yaml:"memory_max"`
	MemorySwapMax    string `yaml:"memory_swap_max"`
	CPUAccounting    *bool  `yaml:"cpu_accounting"`
	IOAccounting     *bool  `yaml:"io_accounting"`
	MemoryAccounting *bool  `yaml:"memory_accounting"`
}

type rawSystemdUnit struct {
	Name                    string            `yaml:"name"`
	LoadState               string            `yaml:"load_state"`
	UnitFileState           string            `yaml:"unit_file_state"`
	OnFailure               string            `yaml:"on_failure"`
	Slice                   string            `yaml:"slice"`
	ManageSlice             *bool             `yaml:"manage_slice"`
	ManageRestart           *bool             `yaml:"manage_restart"`
	ManageNoNewPrivileges   *bool             `yaml:"manage_no_new_privileges"`
	CPUWeight               int               `yaml:"cpu_weight"`
	IOWeight                int               `yaml:"io_weight"`
	MemoryHigh              string            `yaml:"memory_high"`
	MemoryMax               string            `yaml:"memory_max"`
	MemorySwapMax           string            `yaml:"memory_swap_max"`
	TasksMax                int               `yaml:"tasks_max"`
	TimeoutStopSec          string            `yaml:"timeout_stop_sec"`
	Nice                    *int              `yaml:"nice"`
	StateDirectory          string            `yaml:"state_directory"`
	Environment             map[string]string `yaml:"environment"`
	OnCalendar              string            `yaml:"on_calendar"`
	Persistent              *bool             `yaml:"persistent"`
	RandomizedDelaySec      string            `yaml:"randomized_delay_sec"`
	OnBootSec               string            `yaml:"on_boot_sec"`
	OnUnitActiveSec         string            `yaml:"on_unit_active_sec"`
	Restart                 string            `yaml:"restart"`
	ActiveState             string            `yaml:"active_state"`
	SubState                string            `yaml:"sub_state"`
	NoNewPrivileges         *bool             `yaml:"no_new_privileges"`
	SecurityProfile         string            `yaml:"security_profile"`
	PrivateDevices          *bool             `yaml:"private_devices"`
	ProtectKernelTunables   *bool             `yaml:"protect_kernel_tunables"`
	ProtectKernelModules    *bool             `yaml:"protect_kernel_modules"`
	ProtectKernelLogs       *bool             `yaml:"protect_kernel_logs"`
	ProtectClock            *bool             `yaml:"protect_clock"`
	ProtectHostname         *bool             `yaml:"protect_hostname"`
	RestrictRealtime        *bool             `yaml:"restrict_realtime"`
	LockPersonality         *bool             `yaml:"lock_personality"`
	SystemCallArchitectures string            `yaml:"system_call_architectures"`
	RestrictAddressFamilies string            `yaml:"restrict_address_families"`
}

type rawKernelWaiver struct {
	CurrentRunning string `yaml:"current_running"`
	TargetVersion  string `yaml:"target_version"`
	Expires        string `yaml:"expires"`
}

type rawAptRepo struct {
	Name          string `yaml:"name"`
	Types         string `yaml:"types"`
	URIs          string `yaml:"uris"`
	Suites        string `yaml:"suites"`
	Components    string `yaml:"components"`
	Architectures string `yaml:"architectures"`
	SignedBy      string `yaml:"signed_by"`
}

type rawPinStanza struct {
	Package     string `yaml:"package"`
	Pin         string `yaml:"pin"`
	PinPriority int    `yaml:"pin_priority"`
}

type rawAptPin struct {
	Name    string         `yaml:"name"`
	Stanzas []rawPinStanza `yaml:"stanzas"`
}

type rawDeclaredPackage struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
	Source  string `yaml:"source"`
	Notes   string `yaml:"notes"`
}

type rawHostTopologyFile struct {
	HostTopologyApplyLive bool             `yaml:"host_topology_apply_live"`
	HostTopology          *rawHostTopology `yaml:"host_topology"`
}

// rawHostTopology intentionally omits unrelated sibling sections (such as
// declared_packages, manual_packages, expected_containers)
// so shared host manifests load cleanly while ports_baseline, nftables_baseline,
// and storage_baseline stay strictly decoded and validated.
type rawHostTopology struct {
	PortsBaseline    rawPortsBaseline     `yaml:"ports_baseline"`
	NftablesBaseline *rawNftablesBaseline `yaml:"nftables_baseline"`
	StorageBaseline  rawStorageBaseline   `yaml:"storage_baseline"`
}

type rawNftablesBaseline struct {
	Table     string   `yaml:"table"`
	Chain     string   `yaml:"chain"`
	ChainType string   `yaml:"chain_type"`
	Hook      string   `yaml:"hook"`
	Priority  string   `yaml:"priority"`
	Policy    string   `yaml:"policy"`
	Rules     []string `yaml:"rules"`
}

type rawPortsBaseline struct {
	LANIPs   []string      `yaml:"lan_ips"`
	Public   []rawListener `yaml:"public"`
	Wildcard []rawListener `yaml:"wildcard"`
	LAN      []rawListener `yaml:"lan"`
	Loopback []rawListener `yaml:"loopback"`
}

type rawListener struct {
	Port            int    `yaml:"port"`
	Addr            string `yaml:"addr"`
	BindAddr        string `yaml:"bind_addr"`
	Process         string `yaml:"process"`
	ExpectedProcess string `yaml:"expected_process"`
	Owner           string `yaml:"owner"`
	Note            string `yaml:"note"`
}

type rawStorageBaseline struct {
	FstabMounts            []rawFstabMount   `yaml:"fstab_mounts"`
	ExcludedFSTypes        []string          `yaml:"excluded_fstypes"`
	ExcludedTargetPrefixes []string          `yaml:"excluded_target_prefixes"`
	LiveMounts             []rawLiveMount    `yaml:"live_mounts"`
	SwapDevices            []rawSwapDevice   `yaml:"swap_devices"`
	DockerVolumes          []rawDockerVolume `yaml:"docker_volumes"`
}

type rawFstabMount struct {
	Target  string `yaml:"target"`
	Source  string `yaml:"source"`
	FSType  string `yaml:"fstype"`
	Options string `yaml:"options"`
}

type rawLiveMount struct {
	Target          string   `yaml:"target"`
	Source          string   `yaml:"source"`
	FSType          string   `yaml:"fstype"`
	RequiredOptions []string `yaml:"required_options"`
}

type rawSwapDevice struct {
	Name           string   `yaml:"name"`
	Type           string   `yaml:"type"`
	MinSizeGB      *int     `yaml:"min_size_gb"`
	MinSizeGiB     *float64 `yaml:"min_size_gib"`
	NominalSizeGiB *float64 `yaml:"nominal_size_gib"`
	Note           string   `yaml:"note"`
}

type rawDockerVolume struct {
	Name           string  `yaml:"name"`
	Driver         string  `yaml:"driver"`
	Lifecycle      string  `yaml:"lifecycle"`
	OwnerContainer *string `yaml:"owner_container"`
	MountDest      string  `yaml:"mount_dest"`
	Anonymous      *bool   `yaml:"anonymous"`
	RetainUntil    string  `yaml:"retain_until"`
	Note           string  `yaml:"note"`
}

type rawDockerFile struct {
	Docker             *rawDockerSection               `yaml:"docker"`
	ContainerCaps      map[string]rawContainerCap      `yaml:"container_caps"`
	ExpectedContainers map[string]rawExpectedContainer `yaml:"expected_containers"`
}

type rawDockerSection struct {
	Containers        []rawDockerContainer        `yaml:"containers"`
	SandboxInvariants *rawDockerSandboxInvariants `yaml:"sandbox_invariants"`
}

type rawDockerSandboxInvariants struct {
	RequireMemoryLimitOnRunning      bool     `yaml:"require_memory_limit_on_running"`
	UncappedRunningAllowlist         []string `yaml:"uncapped_running_allowlist"`
	ExpectedExitedRollbackContainers []string `yaml:"expected_exited_rollback_containers"`
	ExitedRollbackRetainUntil        string   `yaml:"exited_rollback_retain_until"`
}

type rawDockerContainer struct {
	Name                 string `yaml:"name"`
	Image                string `yaml:"image"`
	ImagePrefix          string `yaml:"image_prefix"`
	RequireDigestPin     bool   `yaml:"require_digest_pin"`
	ExpectedState        string `yaml:"expected_state"`
	RequireHealthcheck   bool   `yaml:"require_healthcheck"`
	ExpectedHealth       string `yaml:"expected_health"`
	HealthcheckSubstring string `yaml:"healthcheck_substring"`
	RestartPolicy        string `yaml:"restart_policy"`
	MemoryBytes          int64  `yaml:"memory_bytes"`
	MinMemoryBytes       int64  `yaml:"min_memory_bytes"`
	MemorySwapBytes      *int64 `yaml:"memory_swap_bytes"`
	NanoCPUs             int64  `yaml:"nano_cpus"`
	PidsLimit            *int64 `yaml:"pids_limit"`
	CgroupParent         string `yaml:"cgroup_parent"`
	OomScoreAdj          *int   `yaml:"oom_score_adj"`
	StopTimeoutSeconds   *int   `yaml:"stop_timeout_seconds"`
}

type rawContainerCap struct {
	Memory     string `yaml:"memory"`
	MemorySwap string `yaml:"memory_swap"`
	PidsLimit  *int64 `yaml:"pids_limit"`
	Tier       string `yaml:"tier"`
	Section    string `yaml:"section"`
	Note       string `yaml:"note"`
}

type rawExpectedContainer struct {
	ContainerName                string `yaml:"container_name"`
	ExpectedMemLimitBytes        int64  `yaml:"expected_mem_limit_bytes"`
	ExpectedPidsLimit            *int64 `yaml:"expected_pids_limit"`
	ExpectedSlice                string `yaml:"expected_slice"`
	ExpectedStopGraceSeconds     *int   `yaml:"expected_stop_grace_seconds"`
	ExpectedOomScoreAdj          *int   `yaml:"expected_oom_score_adj"`
	ExpectedHealthcheckSubstring string `yaml:"expected_healthcheck_substring"`
	RequireDigestPin             bool   `yaml:"require_digest_pin"`
}

// Load parses declarative YAML files into a TargetInventory.
// Optional domain sections remain nil when absent.
func Load(opts LoadOptions) (*domain.TargetInventory, error) {
	if opts.HostVarsPath == "" && opts.HostTopologyPath == "" && opts.DockerPath == "" && opts.ServerConfigsPath == "" {
		return nil, fmt.Errorf("at least one inventory path (--inventory, --host-topology, --docker-inventory, or --server-configs) is required")
	}

	inv := &domain.TargetInventory{}

	if opts.HostVarsPath != "" {
		data, err := os.ReadFile(opts.HostVarsPath)
		if err != nil {
			return nil, fmt.Errorf("read inventory %q: %w", opts.HostVarsPath, err)
		}
		var hv rawHostVars
		if err := yaml.Unmarshal(data, &hv); err != nil {
			return nil, fmt.Errorf("parse inventory %q: %w", opts.HostVarsPath, err)
		}
		inv.Host = strings.TrimSuffix(filepath.Base(opts.HostVarsPath), filepath.Ext(opts.HostVarsPath))
		if len(hv.SystemdSlices) > 0 || len(hv.SystemdUnits) > 0 {
			inv.Systemd = convertSystemd(hv.SystemdSlices, hv.SystemdUnits)
		}
		if len(hv.AptRepos) > 0 || len(hv.AptPins) > 0 || len(hv.DeclaredPackages) > 0 ||
			len(hv.ManualPackages) > 0 || hv.KernelWaiver != nil || hv.MaxPendingSecurityUpdates != nil {
			inv.Pkg = convertPkg(hv.AptRepos, hv.AptPins, hv.DeclaredPackages, hv.ManualPackages, hv.KernelWaiver, hv.MaxPendingSecurityUpdates)
		}
		dockerTarget, err := convertDockerSources(hv.Docker, hv.ContainerCaps, hv.ExpectedContainers, inv.Docker)
		if err != nil {
			return nil, fmt.Errorf("parse docker baseline in %q: %w", opts.HostVarsPath, err)
		}
		inv.Docker = dockerTarget
		if len(hv.PostgresClusters) > 0 {
			pgTarget, err := convertPostgres(hv.PostgresClusters)
			if err != nil {
				return nil, fmt.Errorf("parse postgres_clusters in %q: %w", opts.HostVarsPath, err)
			}
			inv.Postgres = pgTarget
		}
		if hv.PgBouncerConfig != nil {
			pbTarget, err := convertPgBouncer(hv.PgBouncerConfig)
			if err != nil {
				return nil, fmt.Errorf("parse pgbouncer_config in %q: %w", opts.HostVarsPath, err)
			}
			inv.PgBouncer = pbTarget
		}
		if hv.NginxConfig != nil {
			inv.Nginx = convertNginx(hv.NginxConfig)
		}
		if hv.CaddyConfig != nil {
			inv.Caddy = convertCaddy(hv.CaddyConfig)
		}
		if hv.Files != nil {
			inv.Files = convertFiles(hv.Files)
		}
		if len(hv.DriftIgnores) > 0 {
			inv.Ignores = convertIgnores(hv.DriftIgnores)
		}
	}

	if opts.HostTopologyPath != "" {
		data, err := os.ReadFile(opts.HostTopologyPath)
		if err != nil {
			return nil, fmt.Errorf("read host topology %q: %w", opts.HostTopologyPath, err)
		}
		var tf rawHostTopologyFile
		if err := yaml.Unmarshal(data, &tf); err != nil {
			return nil, fmt.Errorf("parse host topology %q: %w", opts.HostTopologyPath, err)
		}
		if tf.HostTopologyApplyLive {
			return nil, fmt.Errorf("host topology %q: host_topology_apply_live must be false (read-only audit manifest)", opts.HostTopologyPath)
		}
		if tf.HostTopology == nil {
			return nil, fmt.Errorf("host topology %q: missing host_topology section", opts.HostTopologyPath)
		}
		if inv.Host == "" {
			inv.Host = strings.TrimSuffix(filepath.Base(opts.HostTopologyPath), filepath.Ext(opts.HostTopologyPath))
		}
		htTarget, err := convertHostTopology(tf.HostTopology)
		if err != nil {
			return nil, fmt.Errorf("host topology %q: %w", opts.HostTopologyPath, err)
		}
		inv.HostTopology = htTarget
	}

	if opts.DockerPath != "" {
		data, err := os.ReadFile(opts.DockerPath)
		if err != nil {
			return nil, fmt.Errorf("read docker inventory %q: %w", opts.DockerPath, err)
		}
		var df rawDockerFile
		if err := yaml.Unmarshal(data, &df); err != nil {
			return nil, fmt.Errorf("parse docker inventory %q: %w", opts.DockerPath, err)
		}
		if df.Docker == nil && len(df.ContainerCaps) == 0 && len(df.ExpectedContainers) == 0 {
			return nil, fmt.Errorf("docker inventory %q: missing docker, container_caps, or expected_containers section", opts.DockerPath)
		}
		dockerTarget, err := convertDockerSources(df.Docker, df.ContainerCaps, df.ExpectedContainers, inv.Docker)
		if err != nil {
			return nil, fmt.Errorf("parse docker inventory %q: %w", opts.DockerPath, err)
		}
		inv.Docker = dockerTarget
	}

	if opts.ServerConfigsPath != "" {
		data, err := os.ReadFile(opts.ServerConfigsPath)
		if err != nil {
			return nil, fmt.Errorf("read server_configs %q: %w", opts.ServerConfigsPath, err)
		}
		var doc yaml.Node
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("parse server_configs %q: %w", opts.ServerConfigsPath, err)
		}
		var sf rawServerConfigsFile
		if err := yaml.Unmarshal(data, &sf); err != nil {
			return nil, fmt.Errorf("parse server_configs %q: %w", opts.ServerConfigsPath, err)
		}
		if sf.ServerConfigsApplyLive {
			return nil, fmt.Errorf("server_configs %q: server_configs_apply_live must be false (read-only audit manifest)", opts.ServerConfigsPath)
		}
		if sf.ServerConfigsReloadServices {
			return nil, fmt.Errorf("server_configs %q: server_configs_reload_services must be false (read-only audit manifest)", opts.ServerConfigsPath)
		}
		if sf.ServerConfigs == nil {
			return nil, fmt.Errorf("server_configs %q: missing server_configs section", opts.ServerConfigsPath)
		}
		if inv.Host == "" {
			inv.Host = strings.TrimSuffix(filepath.Base(opts.ServerConfigsPath), filepath.Ext(opts.ServerConfigsPath))
		}
		scTarget := convertServerConfigs(sf.ServerConfigs)
		// Walk raw YAML AST to catch forbidden secret keys anywhere (including unknown keys)
		// without storing secret values.
		scTarget.ForbiddenKeys = scanForbiddenYAMLKeys(&doc, "")
		inv.ServerConfigs = scTarget
	}

	return inv, nil
}

func convertSystemd(rawSlices []rawSystemdSlice, rawUnits []rawSystemdUnit) *domain.SystemdTarget {
	out := &domain.SystemdTarget{
		Slices: make([]domain.SystemdSlice, 0, len(rawSlices)),
		Units:  make([]domain.SystemdUnit, 0, len(rawUnits)),
	}
	for _, s := range rawSlices {
		out.Slices = append(out.Slices, domain.SystemdSlice{
			Name:             strings.TrimSpace(s.Name),
			CPUWeight:        s.CPUWeight,
			IOWeight:         s.IOWeight,
			MemoryLow:        strings.TrimSpace(s.MemoryLow),
			MemoryHigh:       strings.TrimSpace(s.MemoryHigh),
			MemoryMax:        strings.TrimSpace(s.MemoryMax),
			MemorySwapMax:    strings.TrimSpace(s.MemorySwapMax),
			CPUAccounting:    s.CPUAccounting,
			IOAccounting:     s.IOAccounting,
			MemoryAccounting: s.MemoryAccounting,
		})
	}
	for _, u := range rawUnits {
		var envMap map[string]string
		if len(u.Environment) > 0 {
			envMap = make(map[string]string, len(u.Environment))
			for k, v := range u.Environment {
				envMap[strings.TrimSpace(k)] = v
			}
		}
		out.Units = append(out.Units, domain.SystemdUnit{
			Name:                    strings.TrimSpace(u.Name),
			LoadState:               strings.TrimSpace(u.LoadState),
			UnitFileState:           strings.TrimSpace(u.UnitFileState),
			OnFailure:               strings.TrimSpace(u.OnFailure),
			Slice:                   strings.TrimSpace(u.Slice),
			ManageSlice:             u.ManageSlice,
			ManageRestart:           u.ManageRestart,
			ManageNoNewPrivileges:   u.ManageNoNewPrivileges,
			CPUWeight:               u.CPUWeight,
			IOWeight:                u.IOWeight,
			MemoryHigh:              strings.TrimSpace(u.MemoryHigh),
			MemoryMax:               strings.TrimSpace(u.MemoryMax),
			MemorySwapMax:           strings.TrimSpace(u.MemorySwapMax),
			TasksMax:                u.TasksMax,
			TimeoutStopSec:          strings.TrimSpace(u.TimeoutStopSec),
			Nice:                    cloneIntPtr(u.Nice),
			StateDirectory:          strings.TrimSpace(u.StateDirectory),
			Environment:             envMap,
			OnCalendar:              strings.TrimSpace(u.OnCalendar),
			Persistent:              u.Persistent,
			RandomizedDelaySec:      strings.TrimSpace(u.RandomizedDelaySec),
			OnBootSec:               strings.TrimSpace(u.OnBootSec),
			OnUnitActiveSec:         strings.TrimSpace(u.OnUnitActiveSec),
			Restart:                 strings.TrimSpace(u.Restart),
			ActiveState:             strings.TrimSpace(u.ActiveState),
			SubState:                strings.TrimSpace(u.SubState),
			NoNewPrivileges:         u.NoNewPrivileges,
			SecurityProfile:         strings.TrimSpace(u.SecurityProfile),
			PrivateDevices:          u.PrivateDevices,
			ProtectKernelTunables:   u.ProtectKernelTunables,
			ProtectKernelModules:    u.ProtectKernelModules,
			ProtectKernelLogs:       u.ProtectKernelLogs,
			ProtectClock:            u.ProtectClock,
			ProtectHostname:         u.ProtectHostname,
			RestrictRealtime:        u.RestrictRealtime,
			LockPersonality:         u.LockPersonality,
			SystemCallArchitectures: strings.TrimSpace(u.SystemCallArchitectures),
			RestrictAddressFamilies: strings.TrimSpace(u.RestrictAddressFamilies),
		})
	}
	return out
}

func convertPkg(rawRepos []rawAptRepo, rawPins []rawAptPin, rawPkgs []rawDeclaredPackage, rawManual []string, rawWaiver *rawKernelWaiver, rawMaxSec *int) *domain.PkgTarget {
	out := &domain.PkgTarget{
		Repos:                     make([]domain.AptRepo, 0, len(rawRepos)),
		Pins:                      make([]domain.AptPin, 0, len(rawPins)),
		Packages:                  make([]domain.DeclaredPackage, 0, len(rawPkgs)),
		MaxPendingSecurityUpdates: cloneIntPtr(rawMaxSec),
	}
	if len(rawManual) > 0 {
		out.ManualPackages = make([]string, 0, len(rawManual))
		for _, m := range rawManual {
			out.ManualPackages = append(out.ManualPackages, strings.TrimSpace(m))
		}
	}
	if rawWaiver != nil {
		out.KernelWaiver = &domain.KernelWaiverTarget{
			CurrentRunning: strings.TrimSpace(rawWaiver.CurrentRunning),
			TargetVersion:  strings.TrimSpace(rawWaiver.TargetVersion),
			Expires:        strings.TrimSpace(rawWaiver.Expires),
		}
	}
	for _, r := range rawRepos {
		out.Repos = append(out.Repos, domain.AptRepo{
			Name:          strings.TrimSpace(r.Name),
			Types:         strings.TrimSpace(r.Types),
			URIs:          strings.TrimSpace(r.URIs),
			Suites:        strings.TrimSpace(r.Suites),
			Components:    strings.TrimSpace(r.Components),
			Architectures: strings.TrimSpace(r.Architectures),
			SignedBy:      strings.TrimSpace(r.SignedBy),
		})
	}
	for _, p := range rawPins {
		stanzas := make([]domain.PinStanza, 0, len(p.Stanzas))
		for _, s := range p.Stanzas {
			stanzas = append(stanzas, domain.PinStanza{
				Package:     strings.TrimSpace(s.Package),
				Pin:         strings.TrimSpace(s.Pin),
				PinPriority: s.PinPriority,
			})
		}
		out.Pins = append(out.Pins, domain.AptPin{
			Name:    strings.TrimSpace(p.Name),
			Stanzas: stanzas,
		})
	}
	for _, pkg := range rawPkgs {
		out.Packages = append(out.Packages, domain.DeclaredPackage{
			Name:    strings.TrimSpace(pkg.Name),
			Version: strings.TrimSpace(pkg.Version),
			Source:  strings.TrimSpace(pkg.Source),
			Notes:   strings.TrimSpace(pkg.Notes),
		})
	}
	return out
}

func convertHostTopology(raw *rawHostTopology) (*domain.HostTopologyTarget, error) {
	const bytesPerGiB int64 = 1024 * 1024 * 1024
	maxGiB := float64(math.MaxInt64 / bytesPerGiB)

	out := &domain.HostTopologyTarget{
		LANIPs:                 raw.PortsBaseline.LANIPs,
		ExcludedFSTypes:        raw.StorageBaseline.ExcludedFSTypes,
		ExcludedTargetPrefixes: raw.StorageBaseline.ExcludedTargetPrefixes,
	}
	appendListeners := func(scope string, items []rawListener) error {
		for i, l := range items {
			addr := strings.TrimSpace(l.Addr)
			bindAddr := strings.TrimSpace(l.BindAddr)
			if addr != "" && bindAddr != "" && addr != bindAddr {
				return fmt.Errorf("ports_baseline.%s[%d]: conflicting addr (%q) and bind_addr (%q)", scope, i, addr, bindAddr)
			}
			if addr == "" {
				addr = bindAddr
			}

			proc := strings.TrimSpace(l.Process)
			expProc := strings.TrimSpace(l.ExpectedProcess)
			if proc != "" && expProc != "" && proc != expProc {
				return fmt.Errorf("ports_baseline.%s[%d]: conflicting process (%q) and expected_process (%q)", scope, i, proc, expProc)
			}
			if proc == "" {
				proc = expProc
			}

			out.Listeners = append(out.Listeners, domain.Listener{
				Scope:   scope,
				Addr:    addr,
				Port:    l.Port,
				Process: proc,
				Note:    strings.TrimSpace(l.Note),
			})
		}
		return nil
	}
	if err := appendListeners(domain.ScopePublic, raw.PortsBaseline.Public); err != nil {
		return nil, err
	}
	if err := appendListeners(domain.ScopeWildcard, raw.PortsBaseline.Wildcard); err != nil {
		return nil, err
	}
	if err := appendListeners(domain.ScopeLAN, raw.PortsBaseline.LAN); err != nil {
		return nil, err
	}
	if err := appendListeners(domain.ScopeLoopback, raw.PortsBaseline.Loopback); err != nil {
		return nil, err
	}

	if raw.NftablesBaseline != nil {
		rules := make([]string, 0, len(raw.NftablesBaseline.Rules))
		for _, r := range raw.NftablesBaseline.Rules {
			rules = append(rules, strings.TrimSpace(r))
		}
		out.Nftables = &domain.NftablesTarget{
			Table:     strings.TrimSpace(raw.NftablesBaseline.Table),
			Chain:     strings.TrimSpace(raw.NftablesBaseline.Chain),
			ChainType: strings.TrimSpace(raw.NftablesBaseline.ChainType),
			Hook:      strings.TrimSpace(raw.NftablesBaseline.Hook),
			Priority:  strings.TrimSpace(raw.NftablesBaseline.Priority),
			Policy:    strings.TrimSpace(raw.NftablesBaseline.Policy),
			Rules:     rules,
		}
	}

	for _, m := range raw.StorageBaseline.FstabMounts {
		out.FstabMounts = append(out.FstabMounts, domain.FstabMount{
			Target:  strings.TrimSpace(m.Target),
			Source:  strings.TrimSpace(m.Source),
			FSType:  strings.TrimSpace(m.FSType),
			Options: strings.TrimSpace(m.Options),
		})
	}
	for _, m := range raw.StorageBaseline.LiveMounts {
		out.LiveMounts = append(out.LiveMounts, domain.LiveMount{
			Target:          strings.TrimSpace(m.Target),
			Source:          strings.TrimSpace(m.Source),
			FSType:          strings.TrimSpace(m.FSType),
			RequiredOptions: m.RequiredOptions,
		})
	}
	for i, s := range raw.StorageBaseline.SwapDevices {
		dev := domain.SwapDevice{
			Name: strings.TrimSpace(s.Name),
			Type: strings.TrimSpace(s.Type),
			Note: strings.TrimSpace(s.Note),
		}
		if s.MinSizeGB != nil {
			dev.MinSizeGB = *s.MinSizeGB
		}
		if s.MinSizeGiB != nil {
			dev.MinSizeGiB = *s.MinSizeGiB
		}
		if s.NominalSizeGiB != nil {
			dev.NominalSizeGiB = *s.NominalSizeGiB
		}
		if s.MinSizeGB != nil && s.MinSizeGiB != nil && !math.IsNaN(*s.MinSizeGiB) && !math.IsInf(*s.MinSizeGiB, 0) {
			if math.Abs(float64(*s.MinSizeGB)-*s.MinSizeGiB) > 1e-9 {
				return nil, fmt.Errorf("storage_baseline.swap_devices[%d](%s): conflicting min_size_gb (%d) and min_size_gib (%v)", i, dev.Name, *s.MinSizeGB, *s.MinSizeGiB)
			}
		}
		if s.MinSizeGiB != nil && !math.IsNaN(*s.MinSizeGiB) && !math.IsInf(*s.MinSizeGiB, 0) && *s.MinSizeGiB > 0 && *s.MinSizeGiB <= maxGiB {
			dev.MinSizeBytes = int64(*s.MinSizeGiB * float64(bytesPerGiB))
		} else if s.MinSizeGB != nil && *s.MinSizeGB > 0 {
			dev.MinSizeBytes = int64(*s.MinSizeGB) * bytesPerGiB
		}
		out.SwapDevices = append(out.SwapDevices, dev)
	}
	for _, v := range raw.StorageBaseline.DockerVolumes {
		owner := ""
		if v.OwnerContainer != nil {
			owner = strings.TrimSpace(*v.OwnerContainer)
		}
		out.DockerVolumes = append(out.DockerVolumes, domain.DockerVolume{
			Name:           strings.TrimSpace(v.Name),
			Driver:         strings.TrimSpace(v.Driver),
			Lifecycle:      strings.TrimSpace(v.Lifecycle),
			OwnerContainer: owner,
			MountDest:      strings.TrimSpace(v.MountDest),
			Anonymous:      v.Anonymous,
			RetainUntil:    strings.TrimSpace(v.RetainUntil),
			Note:           strings.TrimSpace(v.Note),
		})
	}
	return out, nil
}

func convertIgnores(raw []rawIgnoreRule) []domain.IgnoreRule {
	out := make([]domain.IgnoreRule, 0, len(raw))
	for _, r := range raw {
		out = append(out, domain.IgnoreRule{
			Key:     strings.TrimSpace(r.Key),
			Field:   strings.TrimSpace(r.Field),
			Reason:  strings.TrimSpace(r.Reason),
			Expires: strings.TrimSpace(r.Expires),
		})
	}
	return out
}

func convertDockerSources(
	raw *rawDockerSection,
	caps map[string]rawContainerCap,
	expected map[string]rawExpectedContainer,
	existing *domain.DockerTarget,
) (*domain.DockerTarget, error) {
	if raw == nil && len(caps) == 0 && len(expected) == 0 {
		return existing, nil
	}
	byName := make(map[string]domain.DockerContainerTarget)
	if existing != nil {
		for _, c := range existing.Containers {
			if err := mergeDockerContainer(byName, c); err != nil {
				return nil, err
			}
		}
	}

	if raw != nil {
		for _, c := range raw.Containers {
			t := domain.DockerContainerTarget{
				Name:                 strings.TrimPrefix(strings.TrimSpace(c.Name), "/"),
				Image:                strings.TrimSpace(c.Image),
				ImagePrefix:          strings.TrimSpace(c.ImagePrefix),
				RequireDigestPin:     c.RequireDigestPin,
				ExpectedState:        strings.TrimSpace(c.ExpectedState),
				RequireHealthcheck:   c.RequireHealthcheck,
				ExpectedHealth:       strings.TrimSpace(c.ExpectedHealth),
				HealthcheckSubstring: strings.TrimSpace(c.HealthcheckSubstring),
				RestartPolicy:        strings.TrimSpace(c.RestartPolicy),
				MemoryBytes:          c.MemoryBytes,
				MinMemoryBytes:       c.MinMemoryBytes,
				MemorySwapBytes:      cloneInt64Ptr(c.MemorySwapBytes),
				NanoCPUs:             c.NanoCPUs,
				PidsLimit:            cloneInt64Ptr(c.PidsLimit),
				CgroupParent:         strings.TrimSpace(c.CgroupParent),
				OomScoreAdj:          cloneIntPtr(c.OomScoreAdj),
				StopTimeoutSeconds:   cloneIntPtr(c.StopTimeoutSeconds),
			}
			if err := mergeDockerContainer(byName, t); err != nil {
				return nil, err
			}
		}
	}

	capNames := make([]string, 0, len(caps))
	for name := range caps {
		capNames = append(capNames, name)
	}
	slices.Sort(capNames)
	for _, rawName := range capNames {
		c := caps[rawName]
		name := strings.TrimPrefix(strings.TrimSpace(rawName), "/")
		t := domain.DockerContainerTarget{
			Name:      name,
			PidsLimit: cloneInt64Ptr(c.PidsLimit),
		}
		if strings.TrimSpace(c.Memory) != "" {
			b, inf, err := domain.ParseIECBytes(c.Memory)
			if err != nil || inf {
				return nil, fmt.Errorf("container_caps[%q].memory %q: invalid byte size", name, c.Memory)
			}
			t.MemoryBytes = b
		}
		if strings.TrimSpace(c.MemorySwap) != "" {
			b, inf, err := domain.ParseIECBytes(c.MemorySwap)
			if err != nil || inf {
				return nil, fmt.Errorf("container_caps[%q].memory_swap %q: invalid byte size", name, c.MemorySwap)
			}
			t.MemorySwapBytes = &b
		}
		if err := mergeDockerContainer(byName, t); err != nil {
			return nil, err
		}
	}

	expKeys := make([]string, 0, len(expected))
	for k := range expected {
		expKeys = append(expKeys, k)
	}
	slices.Sort(expKeys)
	for _, key := range expKeys {
		c := expected[key]
		name := strings.TrimPrefix(strings.TrimSpace(c.ContainerName), "/")
		if name == "" {
			name = strings.TrimPrefix(strings.TrimSpace(key), "/")
		}
		t := domain.DockerContainerTarget{
			Name:               name,
			MemoryBytes:        c.ExpectedMemLimitBytes,
			PidsLimit:          cloneInt64Ptr(c.ExpectedPidsLimit),
			CgroupParent:       strings.TrimSpace(c.ExpectedSlice),
			StopTimeoutSeconds: cloneIntPtr(c.ExpectedStopGraceSeconds),
			OomScoreAdj:        cloneIntPtr(c.ExpectedOomScoreAdj),
			RequireDigestPin:   c.RequireDigestPin,
		}
		// .Config.Healthcheck.Test is collected and passed through domain.Redact before storage.
		if hc := strings.TrimSpace(c.ExpectedHealthcheckSubstring); hc != "" {
			t.RequireHealthcheck = true
			t.HealthcheckSubstring = hc
		}
		if err := mergeDockerContainer(byName, t); err != nil {
			return nil, err
		}
	}

	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	slices.Sort(names)
	out := &domain.DockerTarget{
		Containers: make([]domain.DockerContainerTarget, 0, len(names)),
	}
	for _, n := range names {
		out.Containers = append(out.Containers, byName[n])
	}
	if existing != nil && existing.SandboxInvariants != nil {
		out.SandboxInvariants = existing.SandboxInvariants
	}
	if raw != nil && raw.SandboxInvariants != nil {
		inv := raw.SandboxInvariants
		allow := make([]string, 0, len(inv.UncappedRunningAllowlist))
		for _, a := range inv.UncappedRunningAllowlist {
			allow = append(allow, strings.TrimPrefix(strings.TrimSpace(a), "/"))
		}
		exited := make([]string, 0, len(inv.ExpectedExitedRollbackContainers))
		for _, e := range inv.ExpectedExitedRollbackContainers {
			exited = append(exited, strings.TrimPrefix(strings.TrimSpace(e), "/"))
		}
		out.SandboxInvariants = &domain.DockerSandboxInvariants{
			RequireMemoryLimitOnRunning:      inv.RequireMemoryLimitOnRunning,
			UncappedRunningAllowlist:         allow,
			ExpectedExitedRollbackContainers: exited,
			ExitedRollbackRetainUntil:        strings.TrimSpace(inv.ExitedRollbackRetainUntil),
		}
	}
	return out, nil
}

func mergeDockerContainer(byName map[string]domain.DockerContainerTarget, incoming domain.DockerContainerTarget) error {
	name := strings.TrimPrefix(strings.TrimSpace(incoming.Name), "/")
	incoming.Name = name
	prev, exists := byName[name]
	if !exists {
		byName[name] = incoming
		return nil
	}
	if incoming.Image != "" {
		if prev.Image != "" && prev.Image != incoming.Image {
			return fmt.Errorf("conflicting duplicate container %q field image: %q vs %q", name, prev.Image, incoming.Image)
		}
		prev.Image = incoming.Image
	}
	if incoming.ImagePrefix != "" {
		if prev.ImagePrefix != "" && prev.ImagePrefix != incoming.ImagePrefix {
			return fmt.Errorf("conflicting duplicate container %q field image_prefix: %q vs %q", name, prev.ImagePrefix, incoming.ImagePrefix)
		}
		prev.ImagePrefix = incoming.ImagePrefix
	}
	if incoming.RequireDigestPin {
		prev.RequireDigestPin = true
	}
	if incoming.ExpectedState != "" {
		if prev.ExpectedState != "" && prev.ExpectedState != incoming.ExpectedState {
			return fmt.Errorf("conflicting duplicate container %q field expected_state: %q vs %q", name, prev.ExpectedState, incoming.ExpectedState)
		}
		prev.ExpectedState = incoming.ExpectedState
	}
	if incoming.RequireHealthcheck {
		prev.RequireHealthcheck = true
	}
	if incoming.ExpectedHealth != "" {
		if prev.ExpectedHealth != "" && prev.ExpectedHealth != incoming.ExpectedHealth {
			return fmt.Errorf("conflicting duplicate container %q field expected_health: %q vs %q", name, prev.ExpectedHealth, incoming.ExpectedHealth)
		}
		prev.ExpectedHealth = incoming.ExpectedHealth
	}
	if incoming.HealthcheckSubstring != "" {
		if prev.HealthcheckSubstring != "" && prev.HealthcheckSubstring != incoming.HealthcheckSubstring {
			return fmt.Errorf("conflicting duplicate container %q field healthcheck_substring: %q vs %q", name, prev.HealthcheckSubstring, incoming.HealthcheckSubstring)
		}
		prev.HealthcheckSubstring = incoming.HealthcheckSubstring
	}
	if incoming.RestartPolicy != "" {
		if prev.RestartPolicy != "" && prev.RestartPolicy != incoming.RestartPolicy {
			return fmt.Errorf("conflicting duplicate container %q field restart_policy: %q vs %q", name, prev.RestartPolicy, incoming.RestartPolicy)
		}
		prev.RestartPolicy = incoming.RestartPolicy
	}
	if incoming.MemoryBytes != 0 {
		if prev.MemoryBytes != 0 && prev.MemoryBytes != incoming.MemoryBytes {
			return fmt.Errorf("conflicting duplicate container %q field memory_bytes: %d vs %d", name, prev.MemoryBytes, incoming.MemoryBytes)
		}
		prev.MemoryBytes = incoming.MemoryBytes
	}
	if incoming.MinMemoryBytes != 0 {
		if prev.MinMemoryBytes != 0 && prev.MinMemoryBytes != incoming.MinMemoryBytes {
			return fmt.Errorf("conflicting duplicate container %q field min_memory_bytes: %d vs %d", name, prev.MinMemoryBytes, incoming.MinMemoryBytes)
		}
		prev.MinMemoryBytes = incoming.MinMemoryBytes
	}
	if incoming.MemorySwapBytes != nil {
		if prev.MemorySwapBytes != nil && *prev.MemorySwapBytes != *incoming.MemorySwapBytes {
			return fmt.Errorf("conflicting duplicate container %q field memory_swap_bytes: %d vs %d", name, *prev.MemorySwapBytes, *incoming.MemorySwapBytes)
		}
		prev.MemorySwapBytes = cloneInt64Ptr(incoming.MemorySwapBytes)
	}
	if incoming.NanoCPUs != 0 {
		if prev.NanoCPUs != 0 && prev.NanoCPUs != incoming.NanoCPUs {
			return fmt.Errorf("conflicting duplicate container %q field nano_cpus: %d vs %d", name, prev.NanoCPUs, incoming.NanoCPUs)
		}
		prev.NanoCPUs = incoming.NanoCPUs
	}
	if incoming.PidsLimit != nil {
		if prev.PidsLimit != nil && *prev.PidsLimit != *incoming.PidsLimit {
			return fmt.Errorf("conflicting duplicate container %q field pids_limit: %d vs %d", name, *prev.PidsLimit, *incoming.PidsLimit)
		}
		prev.PidsLimit = cloneInt64Ptr(incoming.PidsLimit)
	}
	if incoming.CgroupParent != "" {
		if prev.CgroupParent != "" && prev.CgroupParent != incoming.CgroupParent {
			return fmt.Errorf("conflicting duplicate container %q field cgroup_parent: %q vs %q", name, prev.CgroupParent, incoming.CgroupParent)
		}
		prev.CgroupParent = incoming.CgroupParent
	}
	if incoming.OomScoreAdj != nil {
		if prev.OomScoreAdj != nil && *prev.OomScoreAdj != *incoming.OomScoreAdj {
			return fmt.Errorf("conflicting duplicate container %q field oom_score_adj: %d vs %d", name, *prev.OomScoreAdj, *incoming.OomScoreAdj)
		}
		prev.OomScoreAdj = cloneIntPtr(incoming.OomScoreAdj)
	}
	if incoming.StopTimeoutSeconds != nil {
		if prev.StopTimeoutSeconds != nil && *prev.StopTimeoutSeconds != *incoming.StopTimeoutSeconds {
			return fmt.Errorf("conflicting duplicate container %q field stop_timeout_seconds: %d vs %d", name, *prev.StopTimeoutSeconds, *incoming.StopTimeoutSeconds)
		}
		prev.StopTimeoutSeconds = cloneIntPtr(incoming.StopTimeoutSeconds)
	}
	byName[name] = prev
	return nil
}

func cloneInt64Ptr(v *int64) *int64 {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func cloneIntPtr(v *int) *int {
	if v == nil {
		return nil
	}
	cp := *v
	return &cp
}

func scalarToString(v any, boolAsNumeric bool) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case bool:
		if boolAsNumeric {
			if x {
				return "1", nil
			}
			return "0", nil
		}
		if x {
			return "true", nil
		}
		return "false", nil
	case int:
		return strconv.Itoa(x), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	case uint64:
		return strconv.FormatUint(x, 10), nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	case nil:
		return "", nil
	default:
		return "", fmt.Errorf("expected scalar value, got %T", v)
	}
}

func convertPostgres(raw []rawPostgresCluster) (*domain.PostgresTarget, error) {
	out := &domain.PostgresTarget{Clusters: make([]domain.PostgresClusterTarget, 0, len(raw))}
	for i, c := range raw {
		name := strings.TrimSpace(c.Name)
		ver := c.PGVersion
		if ver == 0 {
			ver = 18
		}
		svc := strings.TrimSpace(c.ServiceName)
		if svc == "" && name != "" {
			svc = fmt.Sprintf("postgresql@%d-%s.service", ver, name)
		}
		dataDir := strings.TrimSpace(c.DataDirectory)
		if dataDir == "" && name != "" {
			dataDir = fmt.Sprintf("/var/lib/postgresql/%d/%s", ver, name)
		}

		dropins := make([]domain.PGConfDropin, 0, len(c.ConfDropins))
		for _, d := range c.ConfDropins {
			settings := make(map[string]string, len(d.Settings))
			for k, v := range d.Settings {
				s, err := scalarToString(v, false)
				if err != nil {
					return nil, fmt.Errorf("cluster[%d] dropin %q setting %q: %w", i, d.Filename, k, err)
				}
				settings[strings.TrimSpace(k)] = s
			}
			dropins = append(dropins, domain.PGConfDropin{
				Filename: strings.TrimSpace(d.Filename),
				Comment:  strings.TrimSpace(d.Comment),
				Settings: settings,
			})
		}

		hba := make([]domain.PGHBARule, 0, len(c.HBARules))
		for _, r := range c.HBARules {
			hba = append(hba, domain.PGHBARule{
				Type:     strings.TrimSpace(r.Type),
				Database: strings.TrimSpace(r.Database),
				User:     strings.TrimSpace(r.User),
				Address:  strings.TrimSpace(r.Address),
				Method:   strings.TrimSpace(r.Method),
				Comment:  strings.TrimSpace(r.Comment),
			})
		}

		roles := make([]domain.PGRoleTarget, 0, len(c.ExpectedRoles))
		for _, r := range c.ExpectedRoles {
			cfg := make(map[string]string, len(r.Config))
			for k, v := range r.Config {
				s, err := scalarToString(v, false)
				if err != nil {
					return nil, fmt.Errorf("cluster[%d] expected_roles %q config %q: %w", i, r.Name, k, err)
				}
				cfg[strings.TrimSpace(k)] = s
			}
			roles = append(roles, domain.PGRoleTarget{
				Name:      strings.TrimSpace(r.Name),
				Superuser: r.Superuser,
				Config:    cfg,
				MemberOf:  r.MemberOf,
			})
		}

		var roleConfigs map[string]map[string]string
		if len(c.RoleConfigs) > 0 {
			roleConfigs = make(map[string]map[string]string, len(c.RoleConfigs))
			for rn, rc := range c.RoleConfigs {
				cfg := make(map[string]string, len(rc))
				for k, v := range rc {
					s, err := scalarToString(v, false)
					if err != nil {
						return nil, fmt.Errorf("cluster[%d] role_configs %q setting %q: %w", i, rn, k, err)
					}
					cfg[strings.TrimSpace(k)] = s
				}
				roleConfigs[strings.TrimSpace(rn)] = cfg
			}
		}

		out.Clusters = append(out.Clusters, domain.PostgresClusterTarget{
			Name:                   name,
			PGVersion:              ver,
			Port:                   c.Port,
			ServiceName:            svc,
			DataDirectory:          dataDir,
			Description:            strings.TrimSpace(c.Description),
			ConfDropins:            dropins,
			HBARules:               hba,
			ExpectedSuperusers:     c.ExpectedSuperusers,
			ExpectedRoles:          roles,
			RoleConfigs:            roleConfigs,
			ForbiddenRoleGrants:    c.ForbiddenRoleGrants,
			AllowedRoleGrants:      c.AllowedRoleGrants,
			ExpectedRoleGrants:     c.ExpectedRoleGrants,
			ManagedAutoConfAllowed: c.ManagedAutoConfAllowed,
		})
	}
	return out, nil
}

func convertPgBouncer(raw *rawPgBouncerConfig) (*domain.PgBouncerTarget, error) {
	etcDir := strings.TrimSpace(raw.EtcDir)
	if etcDir == "" {
		etcDir = "/etc/pgbouncer"
	}
	owner := strings.TrimSpace(raw.Owner)
	if owner == "" {
		owner = "postgres"
	}
	group := strings.TrimSpace(raw.Group)
	if group == "" {
		group = "postgres"
	}
	mode := strings.TrimSpace(raw.Mode)
	if mode == "" {
		mode = "0640"
	}
	userlistMode := strings.TrimSpace(raw.UserlistMode)
	if userlistMode == "" {
		userlistMode = "0600"
	}
	tlsDir := strings.TrimSpace(raw.TLSDir)
	if tlsDir == "" {
		tlsDir = strings.TrimRight(etcDir, "/") + "/tls"
	}
	tlsDirMode := strings.TrimSpace(raw.TLSDirMode)
	if tlsDirMode == "" {
		tlsDirMode = "0700"
	}
	tlsFileMode := strings.TrimSpace(raw.TLSFileMode)
	if tlsFileMode == "" {
		tlsFileMode = "0600"
	}
	fdLimit := domain.DefaultPgBouncerFDLimitSoft
	if raw.FDLimitSoft != nil {
		fdLimit = *raw.FDLimitSoft
	}
	expectedCount := 1
	if raw.UserlistExpectedCount != nil {
		expectedCount = *raw.UserlistExpectedCount
	}

	dbs := make([]domain.PgBouncerDBTarget, 0, len(raw.Databases))
	for _, db := range raw.Databases {
		dbs = append(dbs, domain.PgBouncerDBTarget{
			Name:             strings.TrimSpace(db.Name),
			Host:             strings.TrimSpace(db.Host),
			Port:             db.Port,
			DBName:           strings.TrimSpace(db.DBName),
			PoolSize:         db.PoolSize,
			MaxDBConnections: db.MaxDBConnections,
			ReservePoolSize:  db.ReservePoolSize,
			PoolMode:         strings.TrimSpace(db.PoolMode),
			Comment:          strings.TrimSpace(db.Comment),
		})
	}

	settings := make(map[string]string, len(raw.Settings))
	for k, v := range raw.Settings {
		s, err := scalarToString(v, true)
		if err != nil {
			return nil, fmt.Errorf("settings[%q]: %w", k, err)
		}
		settings[strings.TrimSpace(k)] = s
	}

	hba := make([]domain.PgBouncerHBARule, 0, len(raw.HBARules))
	for _, r := range raw.HBARules {
		hba = append(hba, domain.PgBouncerHBARule{
			Type:     strings.TrimSpace(r.Type),
			Database: strings.TrimSpace(r.Database),
			User:     strings.TrimSpace(r.User),
			Address:  strings.TrimSpace(r.Address),
			Method:   strings.TrimSpace(r.Method),
			Comment:  strings.TrimSpace(r.Comment),
		})
	}

	return &domain.PgBouncerTarget{
		Description:            strings.TrimSpace(raw.Description),
		EtcDir:                 etcDir,
		Owner:                  owner,
		Group:                  group,
		Mode:                   mode,
		UserlistMode:           userlistMode,
		TLSDir:                 tlsDir,
		TLSDirMode:             tlsDirMode,
		TLSFileMode:            tlsFileMode,
		TLSFiles:               raw.TLSFiles,
		UserlistSopsFile:       strings.TrimSpace(raw.UserlistSopsFile),
		UserlistExpectedCount:  expectedCount,
		UserlistExpectedRoles:  raw.UserlistExpectedRoles,
		ExpectedUserlistSHA256: strings.TrimSpace(raw.ExpectedUserlistSHA256),
		FDLimitSoft:            fdLimit,
		Databases:              dbs,
		Settings:               settings,
		HBARules:               hba,
	}, nil
}

func convertNginx(raw *rawNginxConfig) *domain.NginxTarget {
	confDir := strings.TrimSpace(raw.ConfDir)
	if confDir == "" {
		confDir = "/etc/nginx/conf.d"
	}
	mainConfig := strings.TrimSpace(raw.MainConfig)
	if mainConfig == "" {
		mainConfig = "/etc/nginx/nginx.conf"
	}
	managed := make([]domain.NginxFileTarget, 0, len(raw.ManagedFiles))
	for _, f := range raw.ManagedFiles {
		managed = append(managed, domain.NginxFileTarget{
			Src:            strings.TrimSpace(f.Src),
			Dest:           strings.TrimSpace(f.Dest),
			Owner:          strings.TrimSpace(f.Owner),
			Group:          strings.TrimSpace(f.Group),
			Mode:           strings.TrimSpace(f.Mode),
			ExpectedSHA256: strings.TrimSpace(f.ExpectedSHA256),
		})
	}
	secrets := make([]domain.StatOnlyFile, 0, len(raw.ExternalSecretFiles))
	for _, s := range raw.ExternalSecretFiles {
		secrets = append(secrets, domain.StatOnlyFile{
			Path:   strings.TrimSpace(s.Path),
			Owner:  strings.TrimSpace(s.Owner),
			Group:  strings.TrimSpace(s.Group),
			Mode:   strings.TrimSpace(s.Mode),
			Reason: strings.TrimSpace(s.Reason),
		})
	}
	return &domain.NginxTarget{
		ConfDir:               confDir,
		MainConfig:            mainConfig,
		ManagedFiles:          managed,
		ExternalSecretFiles:   secrets,
		IgnoredEntries:        raw.IgnoredEntries,
		IgnoredSecretPatterns: raw.IgnoredSecretPatterns,
	}
}

func convertCaddy(raw *rawCaddyConfig) *domain.CaddyTarget {
	managed := make([]domain.CaddyFileTarget, 0, len(raw.ManagedFiles))
	for _, f := range raw.ManagedFiles {
		managed = append(managed, domain.CaddyFileTarget{
			Dest:           strings.TrimSpace(f.Dest),
			Owner:          strings.TrimSpace(f.Owner),
			Group:          strings.TrimSpace(f.Group),
			Mode:           strings.TrimSpace(f.Mode),
			ExpectedSHA256: strings.TrimSpace(f.ExpectedSHA256),
		})
	}
	certs := make([]domain.TLSCertTarget, 0, len(raw.TLSCerts))
	for _, c := range raw.TLSCerts {
		certs = append(certs, domain.TLSCertTarget{
			Path:     strings.TrimSpace(c.Path),
			WarnDays: c.WarnDays,
		})
	}
	return &domain.CaddyTarget{
		ConfDir:      strings.TrimSpace(raw.ConfDir),
		MainConfig:   strings.TrimSpace(raw.MainConfig),
		ManagedFiles: managed,
		ValidateCmd:  raw.ValidateCmd,
		TLSCerts:     certs,
	}
}

func convertFiles(raw *rawFilesConfig) *domain.FilesTarget {
	audited := make([]domain.AuditedFileTarget, 0, len(raw.AuditedFiles))
	for _, f := range raw.AuditedFiles {
		var iniMap map[string]string
		if f.ExpectedINI != nil {
			iniMap = make(map[string]string, len(f.ExpectedINI))
			for k, v := range f.ExpectedINI {
				iniMap[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		audited = append(audited, domain.AuditedFileTarget{
			Path:           strings.TrimSpace(f.Path),
			Owner:          strings.TrimSpace(f.Owner),
			Group:          strings.TrimSpace(f.Group),
			Mode:           strings.TrimSpace(f.Mode),
			PresenceOnly:   f.PresenceOnly,
			ExpectedSHA256: strings.TrimSpace(f.ExpectedSHA256),
			ExpectedJSON:   normalizeAnyMap(f.ExpectedJSON),
			ExpectedINI:    iniMap,
		})
	}
	absent := make([]string, 0, len(raw.AbsentPaths))
	for _, p := range raw.AbsentPaths {
		absent = append(absent, strings.TrimSpace(p))
	}
	bins := make([]domain.DeclaredBinaryTarget, 0, len(raw.DeclaredBinaries))
	for _, b := range raw.DeclaredBinaries {
		var args []string
		if len(b.VersionArgs) > 0 {
			args = append([]string(nil), b.VersionArgs...)
		}
		bins = append(bins, domain.DeclaredBinaryTarget{
			Path:                     strings.TrimSpace(b.Path),
			Owner:                    strings.TrimSpace(b.Owner),
			Group:                    strings.TrimSpace(b.Group),
			Mode:                     strings.TrimSpace(b.Mode),
			ExpectedSHA256:           strings.TrimSpace(b.ExpectedSHA256),
			VersionArgs:              args,
			ExpectedVersionSubstring: b.ExpectedVersionSubstring,
		})
	}
	backups := make([]domain.BackupFreshnessTarget, 0, len(raw.BackupFreshness))
	for _, bf := range raw.BackupFreshness {
		backups = append(backups, domain.BackupFreshnessTarget{
			Name:                 strings.TrimSpace(bf.Name),
			Dir:                  strings.TrimSpace(bf.Dir),
			Glob:                 bf.Glob,
			MaxAgeHours:          bf.MaxAgeHours,
			RequireSHA256Sidecar: bf.RequireSHA256Sidecar,
		})
	}
	return &domain.FilesTarget{
		AuditedFiles:     audited,
		AbsentPaths:      absent,
		DeclaredBinaries: bins,
		BackupFreshness:  backups,
	}
}

func scanForbiddenYAMLKeys(node *yaml.Node, prefix string) []string {
	if node == nil {
		return nil
	}
	var found []string
	switch node.Kind {
	case yaml.DocumentNode:
		for _, c := range node.Content {
			found = append(found, scanForbiddenYAMLKeys(c, prefix)...)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := strings.TrimSpace(node.Content[i].Value)
			next := k
			if prefix != "" {
				next = prefix + "." + k
			}
			if domain.IsForbiddenServerConfigKey(k) {
				found = append(found, next)
			}
			found = append(found, scanForbiddenYAMLKeys(node.Content[i+1], next)...)
		}
	case yaml.SequenceNode:
		for i, c := range node.Content {
			found = append(found, scanForbiddenYAMLKeys(c, fmt.Sprintf("%s[%d]", prefix, i))...)
		}
	}
	return found
}

func normalizeAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = normalizeAnyVal(v)
	}
	return out
}

func normalizeAnyVal(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return normalizeAnyMap(t)
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[fmt.Sprintf("%v", k)] = normalizeAnyVal(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, item := range t {
			out[i] = normalizeAnyVal(item)
		}
		return out
	default:
		return v
	}
}

func convertServerConfigs(raw *rawServerConfigs) *domain.ServerConfigsTarget {
	out := &domain.ServerConfigsTarget{}
	if r := raw.Redis; r != nil {
		out.Redis = &domain.ServerConfigsRedisTarget{
			ConfPath:         strings.TrimSpace(r.ConfPath),
			Owner:            strings.TrimSpace(r.Owner),
			Group:            strings.TrimSpace(r.Group),
			Mode:             strings.TrimSpace(r.Mode),
			ManageMode:       strings.TrimSpace(r.ManageMode),
			Settings:         r.Settings,
			ACLRulesRedacted: r.ACLRulesRedacted,
		}
	}
	if p := raw.PgBackRest; p != nil {
		dir := strings.TrimSpace(p.Dir)
		if dir == "" {
			dir = "/etc/pgbackrest"
		}
		convertPGB := func(in []rawSCPgBackRestFileEntry) []domain.PgBackRestFileTarget {
			res := make([]domain.PgBackRestFileTarget, 0, len(in))
			for _, f := range in {
				res = append(res, domain.PgBackRestFileTarget{
					Filename:   strings.TrimSpace(f.Filename),
					Owner:      strings.TrimSpace(f.Owner),
					Group:      strings.TrimSpace(f.Group),
					Mode:       strings.TrimSpace(f.Mode),
					ManageMode: strings.TrimSpace(f.ManageMode),
					Reason:     strings.TrimSpace(f.Reason),
					Sections:   f.Sections,
				})
			}
			return res
		}
		out.PgBackRest = &domain.ServerConfigsPgBackRestTarget{
			Dir:            dir,
			ManagedFiles:   convertPGB(p.ManagedFiles),
			AuditOnlyFiles: convertPGB(p.AuditOnlyFiles),
		}
	}
	if pr := raw.Prometheus; pr != nil {
		dir := strings.TrimSpace(pr.Dir)
		if dir == "" {
			dir = "/etc/prometheus"
		}
		secrets := make([]domain.StatOnlyFile, 0, len(pr.ExternalSecretFiles))
		for _, s := range pr.ExternalSecretFiles {
			secrets = append(secrets, domain.StatOnlyFile{
				Path:   strings.TrimSpace(s.Path),
				Owner:  strings.TrimSpace(s.Owner),
				Group:  strings.TrimSpace(s.Group),
				Mode:   strings.TrimSpace(s.Mode),
				Reason: strings.TrimSpace(s.Reason),
			})
		}
		defs := make([]domain.PrometheusDefaultTarget, 0, len(pr.Defaults))
		for _, d := range pr.Defaults {
			defs = append(defs, domain.PrometheusDefaultTarget{
				Name:       strings.TrimSpace(d.Name),
				Owner:      strings.TrimSpace(d.Owner),
				Group:      strings.TrimSpace(d.Group),
				Mode:       strings.TrimSpace(d.Mode),
				ManageMode: strings.TrimSpace(d.ManageMode),
				Comment:    strings.TrimSpace(d.Comment),
				Env:        d.Env,
			})
		}
		out.Prometheus = &domain.ServerConfigsPrometheusTarget{
			Dir:                 dir,
			HubConfigPath:       strings.TrimSpace(pr.HubConfigPath),
			Owner:               strings.TrimSpace(pr.Owner),
			Group:               strings.TrimSpace(pr.Group),
			Mode:                strings.TrimSpace(pr.Mode),
			ExternalSecretFiles: secrets,
			IgnoredDirEntries:   pr.IgnoredDirEntries,
			Config:              normalizeAnyMap(pr.Config),
			Defaults:            defs,
		}
	}
	if v := raw.Vector; v != nil {
		out.Vector = &domain.ServerConfigsVectorTarget{
			ConfigPath: strings.TrimSpace(v.ConfigPath),
			Owner:      strings.TrimSpace(v.Owner),
			Group:      strings.TrimSpace(v.Group),
			Mode:       strings.TrimSpace(v.Mode),
			ManageMode: strings.TrimSpace(v.ManageMode),
			Config:     normalizeAnyMap(v.Config),
		}
	}
	if s := raw.Sysctl; s != nil {
		dir := strings.TrimSpace(s.Dir)
		if dir == "" {
			dir = "/etc/sysctl.d"
		}
		files := make([]domain.SysctlFileTarget, 0, len(s.ManagedFiles))
		for _, f := range s.ManagedFiles {
			files = append(files, domain.SysctlFileTarget{
				Filename: strings.TrimSpace(f.Filename),
				Owner:    strings.TrimSpace(f.Owner),
				Group:    strings.TrimSpace(f.Group),
				Mode:     strings.TrimSpace(f.Mode),
				Comment:  strings.TrimSpace(f.Comment),
				Settings: f.Settings,
			})
		}
		out.Sysctl = &domain.ServerConfigsSysctlTarget{
			Dir:               dir,
			IgnoredDirEntries: s.IgnoredDirEntries,
			ManagedFiles:      files,
		}
	}
	if lr := raw.Logrotate; lr != nil {
		dir := strings.TrimSpace(lr.Dir)
		if dir == "" {
			dir = "/etc/logrotate.d"
		}
		files := make([]domain.LogrotateFileTarget, 0, len(lr.ManagedFiles))
		for _, f := range lr.ManagedFiles {
			files = append(files, domain.LogrotateFileTarget{
				Name:    strings.TrimSpace(f.Name),
				Owner:   strings.TrimSpace(f.Owner),
				Group:   strings.TrimSpace(f.Group),
				Mode:    strings.TrimSpace(f.Mode),
				Content: f.Content,
			})
		}
		out.Logrotate = &domain.ServerConfigsLogrotateTarget{
			Dir:          dir,
			ManagedFiles: files,
		}
	}
	if u := raw.UFW; u != nil {
		rules := make([]domain.UFWRuleTarget, 0, len(u.Rules))
		for _, r := range u.Rules {
			rules = append(rules, domain.UFWRuleTarget{
				To:     strings.TrimSpace(r.To),
				Action: strings.TrimSpace(r.Action),
				From:   strings.TrimSpace(r.From),
			})
		}
		out.UFW = &domain.ServerConfigsUFWTarget{
			ManageMode:     strings.TrimSpace(u.ManageMode),
			ExpectedStatus: strings.TrimSpace(u.ExpectedStatus),
			Rules:          rules,
		}
	}
	if af := raw.Airflow; af != nil {
		out.Airflow = &domain.ServerConfigsAirflowTarget{
			ManageMode:   strings.TrimSpace(af.ManageMode),
			EnvPath:      strings.TrimSpace(af.EnvPath),
			DBPort:       af.DBPort,
			DBName:       strings.TrimSpace(af.DBName),
			NonSecretEnv: af.NonSecretEnv,
			Pools:        af.Pools,
		}
	}
	return out
}
