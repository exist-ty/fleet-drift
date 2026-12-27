package collect

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

// DefaultProfileBaseDir is the only allowed directory for root-owned collector profiles.
const DefaultProfileBaseDir = "/etc/fleet-drift"

// PostgresClusterProfile configures one PostgreSQL cluster inspected by the collector.
type PostgresClusterProfile struct {
	Name        string `yaml:"name"`
	PGVersion   int    `yaml:"pg_version"`
	Port        int    `yaml:"port"`
	ServiceName string `yaml:"service_name"`
}

// PgBouncerProfile configures read-only PgBouncer metadata paths inspected by the collector.
type PgBouncerProfile struct {
	EtcDir   string   `yaml:"etc_dir"`
	TLSDir   string   `yaml:"tls_dir"`
	TLSFiles []string `yaml:"tls_files"`
}

// NginxProfile configures read-only Nginx paths inspected by the collector.
type NginxProfile struct {
	ConfDir             string   `yaml:"conf_dir"`
	MainConfig          string   `yaml:"main_config"`
	ManagedFiles        []string `yaml:"managed_files"`
	ExternalSecretFiles []string `yaml:"external_secret_files"`
}

// ServerConfigsProfile configures read-only server_configs paths inspected by the collector.
type ServerConfigsProfile struct {
	RedisConfPath         string   `yaml:"redis_conf_path"`
	PgBackRestDir         string   `yaml:"pgbackrest_dir"`
	PgBackRestFiles       []string `yaml:"pgbackrest_files"`
	PrometheusDir         string   `yaml:"prometheus_dir"`
	PrometheusHubConfig   string   `yaml:"prometheus_hub_config_path"`
	PrometheusSecretFiles []string `yaml:"prometheus_external_secret_files"`
	PrometheusDefaults    []string `yaml:"prometheus_defaults"`
	VectorConfigPath      string   `yaml:"vector_config_path"`
	SysctlDir             string   `yaml:"sysctl_dir"`
	SysctlFiles           []string `yaml:"sysctl_files"`
	SysctlKeys            []string `yaml:"sysctl_keys"`
	LogrotateDir          string   `yaml:"logrotate_dir"`
	LogrotateFiles        []string `yaml:"logrotate_files"`
	UFW                   bool     `yaml:"ufw"`
	AirflowEnvPath        string   `yaml:"airflow_env_path"`
	AirflowDBPort         int      `yaml:"airflow_db_port"`
	AirflowDBName         string   `yaml:"airflow_db_name"`
}

// CaddyProfile configures read-only Caddy paths and public TLS cert expiry checks.
type CaddyProfile struct {
	ConfDir      string   `yaml:"conf_dir"`
	MainConfig   string   `yaml:"main_config"`
	ManagedFiles []string `yaml:"managed_files"`
	TLSCerts     []string `yaml:"tls_certs"`
}

// AuditedFileProfile configures one audited config file collected without dumping raw contents.
type AuditedFileProfile struct {
	Path      string `yaml:"path"`
	Hash      bool   `yaml:"hash"`
	ParseJSON bool   `yaml:"parse_json"`
	ParseINI  bool   `yaml:"parse_ini"`
}

// DeclaredBinaryProfile configures one declared binary checked for metadata, optional hash, and allowlisted version args.
type DeclaredBinaryProfile struct {
	Path        string   `yaml:"path"`
	Hash        bool     `yaml:"hash"`
	VersionArgs []string `yaml:"version_args"`
}

// BackupFreshnessProfile configures one backup directory freshness check.
type BackupFreshnessProfile struct {
	Name                 string `yaml:"name"`
	Dir                  string `yaml:"dir"`
	Glob                 string `yaml:"glob"`
	RequireSHA256Sidecar bool   `yaml:"require_sha256_sidecar"`
}

// FilesProfile configures read-only files domain inspections.
type FilesProfile struct {
	AuditedFiles     []AuditedFileProfile     `yaml:"audited_files"`
	AbsentPaths      []string                 `yaml:"absent_paths"`
	DeclaredBinaries []DeclaredBinaryProfile  `yaml:"declared_binaries"`
	BackupFreshness  []BackupFreshnessProfile `yaml:"backup_freshness"`
}

// Profile configures which units/filters the read-only host collector probes.
type Profile struct {
	LANIPs                 []string                 `yaml:"lan_ips"`
	ExcludedFSTypes        []string                 `yaml:"excluded_fstypes"`
	ExcludedTargetPrefixes []string                 `yaml:"excluded_target_prefixes"`
	NftablesTable          string                   `yaml:"nftables_table"`
	NftablesChain          string                   `yaml:"nftables_chain"`
	SystemdUnits           []string                 `yaml:"systemd_units"`
	PostgresClusters       []PostgresClusterProfile `yaml:"postgres_clusters"`
	PgBouncer              *PgBouncerProfile        `yaml:"pgbouncer"`
	Nginx                  *NginxProfile            `yaml:"nginx"`
	ServerConfigs          *ServerConfigsProfile    `yaml:"server_configs"`
	Caddy                  *CaddyProfile            `yaml:"caddy"`
	Files                  *FilesProfile            `yaml:"files"`
}

// LoadProfile reads and validates a collector profile under DefaultProfileBaseDir,
// requiring root ownership (UID 0) on both dir and file, O_NOFOLLOW fd open, and no group/other write bits.
func LoadProfile(path string) (*Profile, error) {
	return loadProfileWithPolicy(path, DefaultProfileBaseDir, 0)
}

func loadProfileWithPolicy(path, baseDir string, expectedUID uint32) (prof *Profile, err error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("profile path is empty")
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("profile path %q must be absolute", path)
	}
	cleanBase := filepath.Clean(baseDir)
	cleanPath := filepath.Clean(path)

	if !isWithinDir(cleanPath, cleanBase) {
		return nil, fmt.Errorf("profile path %q is outside allowed directory %q", path, cleanBase)
	}

	dirInfo, err := os.Lstat(cleanBase)
	if err != nil {
		return nil, fmt.Errorf("stat base directory %q: %w", cleanBase, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, fmt.Errorf("base directory %q must be a real directory", cleanBase)
	}
	if dirInfo.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("base directory %q must not be group- or world-writable (mode %04o)", cleanBase, dirInfo.Mode().Perm())
	}
	dirStat, ok := dirInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("base directory %q: unable to inspect ownership", cleanBase)
	}
	if dirStat.Uid != expectedUID {
		return nil, fmt.Errorf("base directory %q must be owned by uid %d (got %d)", cleanBase, expectedUID, dirStat.Uid)
	}

	relPath, err := filepath.Rel(cleanBase, cleanPath)
	if err != nil || relPath == "." || relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("profile path %q is outside allowed directory %q", path, cleanBase)
	}

	// Open root-scoped and O_NOFOLLOW to prevent symlink escapes and TOCTOU races.
	root, err := os.OpenRoot(cleanBase)
	if err != nil {
		return nil, fmt.Errorf("open profile root %q: %w", cleanBase, err)
	}
	defer func() {
		if cerr := root.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close profile root %q: %w", cleanBase, cerr)
		}
	}()

	// Re-verify the opened root handle to close the Lstat/OpenRoot TOCTOU window.
	rootInfo, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("stat opened base directory %q: %w", cleanBase, err)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("base directory %q must be a real directory", cleanBase)
	}
	if rootInfo.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("base directory %q must not be group- or world-writable (mode %04o)", cleanBase, rootInfo.Mode().Perm())
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("base directory %q: unable to inspect ownership", cleanBase)
	}
	if rootStat.Uid != expectedUID {
		return nil, fmt.Errorf("base directory %q must be owned by uid %d (got %d)", cleanBase, expectedUID, rootStat.Uid)
	}

	// Verify every intermediate directory between baseDir and the leaf file is a
	// real non-symlink directory owned by expectedUID with no group/world write bits.
	parts := strings.Split(relPath, string(filepath.Separator))
	if len(parts) > 1 {
		prefix := ""
		for _, seg := range parts[:len(parts)-1] {
			if prefix == "" {
				prefix = seg
			} else {
				prefix = filepath.Join(prefix, seg)
			}
			subInfo, err := root.Lstat(prefix)
			if err != nil {
				return nil, fmt.Errorf("stat intermediate directory %q: %w", prefix, err)
			}
			if subInfo.Mode()&os.ModeSymlink != 0 || !subInfo.IsDir() {
				return nil, fmt.Errorf("intermediate directory %q must be a real non-symlink directory", prefix)
			}
			if subInfo.Mode().Perm()&0o022 != 0 {
				return nil, fmt.Errorf("intermediate directory %q must not be group- or world-writable (mode %04o)", prefix, subInfo.Mode().Perm())
			}
			subStat, ok := subInfo.Sys().(*syscall.Stat_t)
			if !ok {
				return nil, fmt.Errorf("intermediate directory %q: unable to inspect ownership", prefix)
			}
			if subStat.Uid != expectedUID {
				return nil, fmt.Errorf("intermediate directory %q must be owned by uid %d (got %d)", prefix, expectedUID, subStat.Uid)
			}
		}
	}

	f, err := root.OpenFile(relPath, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open profile %q: %w", path, err)
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("close profile %q: %w", path, cerr)
		}
	}()

	finfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened profile %q: %w", path, err)
	}
	if !finfo.Mode().IsRegular() {
		return nil, fmt.Errorf("profile path %q must be a regular file", path)
	}
	if finfo.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("profile %q must not be group- or world-writable (mode %04o)", path, finfo.Mode().Perm())
	}
	statT, ok := finfo.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("profile %q: unable to inspect file ownership", path)
	}
	if statT.Uid != expectedUID {
		return nil, fmt.Errorf("profile %q must be owned by uid %d (got %d)", path, expectedUID, statT.Uid)
	}

	rawBytes, err := io.ReadAll(io.LimitReader(f, maxServerConfigFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read profile %q: %w", path, err)
	}
	if len(rawBytes) > maxServerConfigFileBytes {
		return nil, fmt.Errorf("profile %q exceeds %d byte read limit", path, maxServerConfigFileBytes)
	}

	var parsed Profile
	dec := yaml.NewDecoder(bytes.NewReader(rawBytes))
	dec.KnownFields(true)
	if err := dec.Decode(&parsed); err != nil {
		return nil, fmt.Errorf("parse profile %q: %w", path, err)
	}
	if parsed.NftablesTable != "" && !domain.IsValidNftablesTable(parsed.NftablesTable) {
		return nil, fmt.Errorf("profile %q contains invalid nftables_table %q", path, parsed.NftablesTable)
	}
	if parsed.NftablesChain != "" && !domain.IsValidNftablesChain(parsed.NftablesChain) {
		return nil, fmt.Errorf("profile %q contains invalid nftables_chain %q", path, parsed.NftablesChain)
	}
	for _, u := range parsed.SystemdUnits {
		if !domain.IsValidUnitName(u) {
			return nil, fmt.Errorf("profile %q contains invalid systemd unit name %q", path, u)
		}
	}
	for _, c := range parsed.PostgresClusters {
		if !domain.IsValidPGClusterName(c.Name) {
			return nil, fmt.Errorf("profile %q contains invalid postgres cluster name %q", path, c.Name)
		}
		if c.PGVersion < 16 || c.PGVersion > 20 {
			return nil, fmt.Errorf("profile %q contains invalid postgres version %d for %q", path, c.PGVersion, c.Name)
		}
		if c.Port < 1 || c.Port > 65535 {
			return nil, fmt.Errorf("profile %q contains invalid postgres port %d for %q", path, c.Port, c.Name)
		}
		if c.ServiceName != "" && !domain.IsValidPGServiceName(c.ServiceName) {
			return nil, fmt.Errorf("profile %q contains invalid postgres service name %q", path, c.ServiceName)
		}
	}
	if parsed.PgBouncer != nil {
		if parsed.PgBouncer.EtcDir != "" && !isCanonicalAbs(parsed.PgBouncer.EtcDir) {
			return nil, fmt.Errorf("profile %q contains invalid pgbouncer.etc_dir %q", path, parsed.PgBouncer.EtcDir)
		}
		if parsed.PgBouncer.TLSDir != "" && !isCanonicalAbs(parsed.PgBouncer.TLSDir) {
			return nil, fmt.Errorf("profile %q contains invalid pgbouncer.tls_dir %q", path, parsed.PgBouncer.TLSDir)
		}
		for _, p := range parsed.PgBouncer.TLSFiles {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid pgbouncer.tls_files path %q", path, p)
			}
		}
	}
	if parsed.Nginx != nil {
		if parsed.Nginx.ConfDir != "" && !isCanonicalAbs(parsed.Nginx.ConfDir) {
			return nil, fmt.Errorf("profile %q contains invalid nginx.conf_dir %q", path, parsed.Nginx.ConfDir)
		}
		if parsed.Nginx.MainConfig != "" && !isCanonicalAbs(parsed.Nginx.MainConfig) {
			return nil, fmt.Errorf("profile %q contains invalid nginx.main_config %q", path, parsed.Nginx.MainConfig)
		}
		for _, p := range parsed.Nginx.ManagedFiles {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid nginx.managed_files path %q", path, p)
			}
			if reason := domain.NginxForbiddenArtifactReason(p); reason != "" {
				return nil, fmt.Errorf("profile %q forbids nginx.managed_files path %q (%s)", path, p, reason)
			}
		}
		for _, p := range parsed.Nginx.ExternalSecretFiles {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid nginx.external_secret_files path %q", path, p)
			}
		}
	}
	if sc := parsed.ServerConfigs; sc != nil {
		for label, p := range map[string]string{
			"server_configs.redis_conf_path":            sc.RedisConfPath,
			"server_configs.pgbackrest_dir":             sc.PgBackRestDir,
			"server_configs.prometheus_dir":             sc.PrometheusDir,
			"server_configs.prometheus_hub_config_path": sc.PrometheusHubConfig,
			"server_configs.vector_config_path":         sc.VectorConfigPath,
			"server_configs.sysctl_dir":                 sc.SysctlDir,
			"server_configs.logrotate_dir":              sc.LogrotateDir,
			"server_configs.airflow_env_path":           sc.AirflowEnvPath,
		} {
			if p != "" && !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid %s path %q", path, label, p)
			}
		}
		for _, fn := range sc.PgBackRestFiles {
			if !domain.IsSafeServerConfigFilename(fn) {
				return nil, fmt.Errorf("profile %q contains invalid server_configs.pgbackrest_files entry %q", path, fn)
			}
		}
		for _, p := range sc.PrometheusSecretFiles {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid server_configs.prometheus_external_secret_files path %q", path, p)
			}
		}
		for _, fn := range sc.PrometheusDefaults {
			if !domain.IsSafeServerConfigFilename(fn) {
				return nil, fmt.Errorf("profile %q contains invalid server_configs.prometheus_defaults entry %q", path, fn)
			}
		}
		for _, fn := range sc.SysctlFiles {
			if !domain.IsSafeServerConfigFilename(fn) || !strings.HasSuffix(fn, ".conf") {
				return nil, fmt.Errorf("profile %q contains invalid server_configs.sysctl_files entry %q", path, fn)
			}
		}
		for _, k := range sc.SysctlKeys {
			if !domain.IsSafeSysctlKey(k) {
				return nil, fmt.Errorf("profile %q contains invalid server_configs.sysctl_keys entry %q", path, k)
			}
		}
		for _, fn := range sc.LogrotateFiles {
			if !domain.IsSafeServerConfigFilename(fn) {
				return nil, fmt.Errorf("profile %q contains invalid server_configs.logrotate_files entry %q", path, fn)
			}
		}
		if sc.AirflowDBPort < 0 || sc.AirflowDBPort > 65535 {
			return nil, fmt.Errorf("profile %q contains invalid server_configs.airflow_db_port %d", path, sc.AirflowDBPort)
		}
		if sc.AirflowDBName != "" && !domain.IsSafeDBName(sc.AirflowDBName) {
			return nil, fmt.Errorf("profile %q contains invalid server_configs.airflow_db_name %q", path, sc.AirflowDBName)
		}
	}
	if cd := parsed.Caddy; cd != nil {
		if cd.ConfDir != "" && !isCanonicalAbs(cd.ConfDir) {
			return nil, fmt.Errorf("profile %q contains invalid caddy.conf_dir %q", path, cd.ConfDir)
		}
		if cd.MainConfig != "" {
			if !isCanonicalAbs(cd.MainConfig) {
				return nil, fmt.Errorf("profile %q contains invalid caddy.main_config %q", path, cd.MainConfig)
			}
			if reason := domain.CaddyForbiddenArtifactReason(cd.MainConfig); reason != "" {
				return nil, fmt.Errorf("profile %q forbids caddy.main_config path %q (%s)", path, cd.MainConfig, reason)
			}
		}
		for _, p := range cd.ManagedFiles {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid caddy.managed_files path %q", path, p)
			}
			if reason := domain.CaddyForbiddenArtifactReason(p); reason != "" {
				return nil, fmt.Errorf("profile %q forbids caddy.managed_files path %q (%s)", path, p, reason)
			}
		}
		for _, p := range cd.TLSCerts {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid caddy.tls_certs path %q", path, p)
			}
			if reason := domain.CaddyForbiddenCertKeyReason(p); reason != "" {
				return nil, fmt.Errorf("profile %q forbids caddy.tls_certs path %q (%s)", path, p, reason)
			}
		}
	}
	if fl := parsed.Files; fl != nil {
		seenAudited := make(map[string]bool, len(fl.AuditedFiles))
		for _, af := range fl.AuditedFiles {
			if !isCanonicalAbs(af.Path) {
				return nil, fmt.Errorf("profile %q contains invalid files.audited_files path %q", path, af.Path)
			}
			if seenAudited[af.Path] {
				return nil, fmt.Errorf("profile %q contains duplicate files.audited_files path %q", path, af.Path)
			}
			seenAudited[af.Path] = true
		}
		seenAbsent := make(map[string]bool, len(fl.AbsentPaths))
		for _, p := range fl.AbsentPaths {
			if !isCanonicalAbs(p) {
				return nil, fmt.Errorf("profile %q contains invalid files.absent_paths path %q", path, p)
			}
			if seenAbsent[p] {
				return nil, fmt.Errorf("profile %q contains duplicate files.absent_paths path %q", path, p)
			}
			seenAbsent[p] = true
		}
		seenBins := make(map[string]bool, len(fl.DeclaredBinaries))
		for _, bin := range fl.DeclaredBinaries {
			if !isCanonicalAbs(bin.Path) {
				return nil, fmt.Errorf("profile %q contains invalid files.declared_binaries path %q", path, bin.Path)
			}
			if seenBins[bin.Path] {
				return nil, fmt.Errorf("profile %q contains duplicate files.declared_binaries path %q", path, bin.Path)
			}
			seenBins[bin.Path] = true
			if len(bin.VersionArgs) > 0 && !domain.IsAllowedVersionArgs(bin.VersionArgs) {
				return nil, fmt.Errorf("profile %q contains disallowed files.declared_binaries version_args %v for %q", path, bin.VersionArgs, bin.Path)
			}
		}
		seenBackups := make(map[string]bool, len(fl.BackupFreshness))
		for _, bf := range fl.BackupFreshness {
			if strings.TrimSpace(bf.Name) == "" {
				return nil, fmt.Errorf("profile %q contains empty files.backup_freshness name", path)
			}
			if seenBackups[bf.Name] {
				return nil, fmt.Errorf("profile %q contains duplicate files.backup_freshness name %q", path, bf.Name)
			}
			seenBackups[bf.Name] = true
			if !isCanonicalAbs(bf.Dir) {
				return nil, fmt.Errorf("profile %q contains invalid files.backup_freshness dir %q", path, bf.Dir)
			}
			if !domain.IsSafeFileGlob(bf.Glob) {
				return nil, fmt.Errorf("profile %q contains invalid files.backup_freshness glob %q", path, bf.Glob)
			}
		}
	}
	return &parsed, nil
}

func isCanonicalAbs(p string) bool {
	if !filepath.IsAbs(p) || strings.Contains(p, "//") || strings.ContainsAny(p, "\n\r\x00 \t|") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	return filepath.Clean(p) == p
}

func isWithinDir(path, base string) bool {
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}
