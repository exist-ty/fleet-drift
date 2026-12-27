package collect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

const (
	pgSQLPrefix       = "SET default_transaction_read_only=on; SET statement_timeout='30s'; "
	pgSQLSecretRegex  = "(passw|passphrase|secret|token|api_key|private_key|conninfo|ssl_key_file|ssl_passphrase_command|restore_command|archive_command)"
	pgSQLFileSettings = pgSQLPrefix +
		"SELECT name, CASE WHEN name ~* '" + pgSQLSecretRegex + "' THEN '<redacted>' ELSE coalesce(setting, '') END, " +
		"sourcefile, coalesce(error, '') FROM pg_file_settings ORDER BY sourcefile, seqno;"
	pgSQLHBARules = pgSQLPrefix +
		"SELECT line_number, type, array_to_string(database, ','), array_to_string(user_name, ','), " +
		"coalesce(address, ''), coalesce(netmask, ''), auth_method, coalesce(error, '') " +
		"FROM pg_hba_file_rules ORDER BY line_number;"
	pgSQLRoles = pgSQLPrefix +
		"SELECT rolname, rolsuper, coalesce(array_to_string(rolconfig, ';'), '') " +
		"FROM pg_roles WHERE rolname NOT LIKE 'pg\\_%' ESCAPE '\\' ORDER BY rolname;"
	pgSQLAuthMembers = pgSQLPrefix +
		"SELECT r_role.rolname, r_member.rolname, r_grantor.rolname, " +
		"m.admin_option, m.inherit_option, m.set_option " +
		"FROM pg_auth_members m " +
		"JOIN pg_roles r_role ON r_role.oid = m.roleid " +
		"JOIN pg_roles r_member ON r_member.oid = m.member " +
		"JOIN pg_roles r_grantor ON r_grantor.oid = m.grantor " +
		"ORDER BY r_role.rolname, r_member.rolname;"
)

type pgFS struct {
	etcBase  string
	readDir  func(string) ([]os.DirEntry, error)
	readFile func(string) ([]byte, error)
}

func defaultPGFS() pgFS {
	return pgFS{
		etcBase:  "/etc/postgresql",
		readDir:  os.ReadDir,
		readFile: readRegularNoFollowBounded,
	}
}

func collectPostgres(ctx context.Context, exec CommandExecutor, prof *Profile) (*domain.PostgresSnapshot, error) {
	return collectPostgresWithFS(ctx, exec, prof, defaultPGFS())
}

func collectPostgresWithFS(ctx context.Context, exec CommandExecutor, prof *Profile, fs pgFS) (*domain.PostgresSnapshot, error) {
	snap := &domain.PostgresSnapshot{Clusters: []domain.PostgresClusterActual{}}
	if prof == nil || len(prof.PostgresClusters) == 0 {
		return snap, nil
	}
	for _, cluster := range prof.PostgresClusters {
		if !domain.IsValidPGClusterName(cluster.Name) {
			return nil, fmt.Errorf("invalid postgres cluster name %q", cluster.Name)
		}
		if cluster.PGVersion < 16 || cluster.PGVersion > 20 {
			return nil, fmt.Errorf("unsupported postgres version %d for cluster %q", cluster.PGVersion, cluster.Name)
		}
		if cluster.Port < 1 || cluster.Port > 65535 {
			return nil, fmt.Errorf("invalid postgres port %d for cluster %q", cluster.Port, cluster.Name)
		}
		svc := cluster.ServiceName
		if svc == "" {
			svc = fmt.Sprintf("postgresql@%d-%s.service", cluster.PGVersion, cluster.Name)
		}
		if !domain.IsValidPGServiceName(svc) {
			return nil, fmt.Errorf("invalid postgres service name %q", svc)
		}

		actual := domain.PostgresClusterActual{
			Name:        cluster.Name,
			PGVersion:   cluster.PGVersion,
			Port:        cluster.Port,
			ServiceName: svc,
			ConfFiles:   make(map[string]map[string]string),
			Roles:       make(map[string]domain.PGRoleActual),
		}

		if se, ok := exec.(StatusExecutor); ok {
			stateOut, stateStderr, rc, stateErr := se.RunWithStatus(ctx, "/usr/bin/systemctl", "is-active", svc)
			if stateErr != nil {
				actual.ActiveState = "unknown"
				actual.Error = domain.Redact(stateErr.Error())
			} else {
				actual.ActiveState = strings.TrimSpace(string(stateOut))
				if actual.ActiveState == "" {
					actual.ActiveState = "unknown"
					if msg := strings.TrimSpace(string(stateStderr)); msg != "" {
						actual.Error = domain.Redact(fmt.Sprintf("systemctl is-active exit %d: %s", rc, msg))
					}
				}
			}
		} else {
			stateOut, stateErr := exec.Run(ctx, "/usr/bin/systemctl", "is-active", svc)
			if stateErr != nil {
				stateText := strings.TrimSpace(string(stateOut))
				if stateText == "" || errors.Is(stateErr, context.Canceled) || errors.Is(stateErr, context.DeadlineExceeded) {
					actual.ActiveState = "unknown"
					actual.Error = domain.Redact(stateErr.Error())
				} else {
					actual.ActiveState = stateText
				}
			} else {
				actual.ActiveState = strings.TrimSpace(string(stateOut))
				if actual.ActiveState == "" {
					actual.ActiveState = "unknown"
				}
			}
		}

		etcDir := filepath.Join(fs.etcBase, strconv.Itoa(cluster.PGVersion), cluster.Name)
		confDir := filepath.Join(etcDir, "conf.d")
		if entries, err := fs.readDir(confDir); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				actual.Error = domain.Redact(fmt.Sprintf("read conf.d: %v", err))
			}
		} else {
			for _, entry := range entries {
				if entry.IsDir() {
					continue
				}
				name := entry.Name()
				actual.ConfList = append(actual.ConfList, name)
				if !strings.HasSuffix(name, ".conf") {
					continue
				}
				raw, err := fs.readFile(filepath.Join(confDir, name))
				if err != nil {
					actual.Error = domain.Redact(fmt.Sprintf("read %s: %v", name, err))
					break
				}
				masked := maskPGConfText(string(raw))
				actual.ConfFiles[name] = domain.ParsePGConfText(masked)
			}
			slices.Sort(actual.ConfList)
		}
		if actual.Error == "" {
			hbaPath := filepath.Join(etcDir, "pg_hba.conf")
			if raw, err := fs.readFile(hbaPath); err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					actual.Error = domain.Redact(fmt.Sprintf("read pg_hba.conf: %v", err))
				}
			} else {
				actual.HBALines = domain.ParsePGHBALines(maskPGHBAText(string(raw)))
			}
		}

		if actual.Error == "" {
			if err := queryPostgresCluster(ctx, exec, cluster.Port, &actual); err != nil {
				actual.Reachable = false
				actual.Error = domain.Redact(err.Error())
			} else {
				actual.Reachable = true
			}
		}

		snap.Clusters = append(snap.Clusters, actual)
	}
	return snap, nil
}

func maskPGConfText(text string) string {
	lines := strings.Split(text, "\n")
	for i, ln := range lines {
		lines[i] = domain.MaskPGConfLine(ln)
	}
	return strings.Join(lines, "\n")
}

func maskPGHBAText(text string) string {
	lines := strings.Split(text, "\n")
	for i, ln := range lines {
		lines[i] = domain.MaskPGHBALine(ln)
	}
	return strings.Join(lines, "\n")
}

func runPGQuery(ctx context.Context, exec CommandExecutor, port int, query string) ([]string, error) {
	out, err := exec.Run(ctx,
		"/usr/sbin/runuser",
		"-u", "postgres",
		"--",
		"/usr/bin/psql",
		"-X", "-Atq",
		"-p", strconv.Itoa(port),
		"-d", "postgres",
		"-v", "ON_ERROR_STOP=1",
		"-F", "\t",
		"-c", query,
	)
	if err != nil {
		return nil, err
	}
	var rows []string
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if line == "" || line == "SET" {
			continue
		}
		rows = append(rows, line)
	}
	return rows, nil
}

func queryPostgresCluster(ctx context.Context, exec CommandExecutor, port int, actual *domain.PostgresClusterActual) error {
	fsRows, err := runPGQuery(ctx, exec, port, pgSQLFileSettings)
	if err != nil {
		return fmt.Errorf("query pg_file_settings: %w", err)
	}
	for _, row := range fsRows {
		parts := strings.Split(row, "\t")
		if len(parts) < 4 {
			continue
		}
		actual.FileSettings = append(actual.FileSettings, domain.PGFileSettingRow{
			Name:       parts[0],
			Setting:    domain.RedactPGSettingValue(parts[0], parts[1]),
			SourceFile: parts[2],
			Error:      domain.Redact(parts[3]),
		})
	}

	hbaRows, err := runPGQuery(ctx, exec, port, pgSQLHBARules)
	if err != nil {
		return fmt.Errorf("query pg_hba_file_rules: %w", err)
	}
	for _, row := range hbaRows {
		parts := strings.Split(row, "\t")
		if len(parts) < 8 {
			continue
		}
		actual.HBAFileRules = append(actual.HBAFileRules, domain.PGHBAFileRuleRow{
			LineNumber: parts[0],
			Type:       parts[1],
			Database:   parts[2],
			UserName:   parts[3],
			Address:    parts[4],
			Netmask:    parts[5],
			AuthMethod: parts[6],
			Error:      domain.Redact(parts[7]),
		})
	}

	roleRows, err := runPGQuery(ctx, exec, port, pgSQLRoles)
	if err != nil {
		return fmt.Errorf("query pg_roles: %w", err)
	}
	for _, row := range roleRows {
		parts := strings.Split(row, "\t")
		if len(parts) < 3 {
			continue
		}
		actual.Roles[parts[0]] = domain.PGRoleActual{
			Name:      parts[0],
			Superuser: strings.EqualFold(parts[1], "t"),
			Config:    domain.SplitPGRolConfig(parts[2]),
		}
	}

	memberRows, err := runPGQuery(ctx, exec, port, pgSQLAuthMembers)
	if err != nil {
		return fmt.Errorf("query pg_auth_members: %w", err)
	}
	for _, row := range memberRows {
		parts := strings.Split(row, "\t")
		if len(parts) < 6 {
			continue
		}
		actual.AuthMembers = append(actual.AuthMembers, domain.PGAuthMemberRow{
			RoleName:      parts[0],
			MemberName:    parts[1],
			Grantor:       parts[2],
			AdminOption:   strings.EqualFold(parts[3], "t"),
			InheritOption: strings.EqualFold(parts[4], "t"),
			SetOption:     strings.EqualFold(parts[5], "t"),
		})
	}
	return nil
}
