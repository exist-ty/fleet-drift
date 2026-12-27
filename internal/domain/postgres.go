package domain

import (
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	pgClusterNameRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	pgConfFilenameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.conf$`)
	pgSettingKeyRe   = regexp.MustCompile(`^[a-z_][a-z0-9_.]*$`)
	pgRoleNameRe     = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]*$`)
	pgByteValRe      = regexp.MustCompile(`^([0-9]+)\s*(B|KB|MB|GB|TB)$`)
	pgDurationValRe  = regexp.MustCompile(`^([0-9]+)\s*(us|ms|s|min|h|d)$`)
	pgSecretKeyRe    = regexp.MustCompile(`(?i)(?:^|[._-])(password|passwd|secret|token|api_key|private_key)(?:$|[._-])`)
	pgRedactedKeyRe  = regexp.MustCompile(`(?i)(?:passw|passphrase|secret|token|api_key|private_key|conninfo|ssl_key_file|ssl_passphrase_command|archive_command|restore_command)`)
	pgSecretValueRe  = regexp.MustCompile(`(?i)(?:scram-sha-256\$|(?:^|[^a-z0-9_])(?:password|passwd|secret|token|api_key|private_key)\s*=)`)
	pgServiceNameRe  = regexp.MustCompile(`^[A-Za-z0-9@._:-]+\.service$`)
)

var pgHBATypes = map[string]bool{
	"local":        true,
	"host":         true,
	"hostssl":      true,
	"hostnossl":    true,
	"hostgssenc":   true,
	"hostnogssenc": true,
}

var pgRedactedExactKeys = map[string]bool{
	"primary_conninfo":       true,
	"ssl_key_file":           true,
	"archive_command":        true,
	"restore_command":        true,
	"ssl_passphrase_command": true,
}

// PGConfDropin declares one PostgreSQL conf.d drop-in file.
type PGConfDropin struct {
	Filename string            `json:"filename"`
	Comment  string            `json:"comment,omitempty"`
	Settings map[string]string `json:"settings"`
}

// PGHBARule declares one pg_hba.conf entry.
type PGHBARule struct {
	Type     string `json:"type"`
	Database string `json:"database"`
	User     string `json:"user"`
	Address  string `json:"address,omitempty"`
	Method   string `json:"method"`
	Comment  string `json:"comment,omitempty"`
}

// CanonicalLine formats the rule in canonical whitespace-collapsed pg_hba.conf form.
func (r PGHBARule) CanonicalLine() string {
	if r.Type == "local" {
		return fmt.Sprintf("%s %s %s %s", r.Type, r.Database, r.User, r.Method)
	}
	return fmt.Sprintf("%s %s %s %s %s", r.Type, r.Database, r.User, r.Address, r.Method)
}

// PGRoleTarget declares expected attributes for one PostgreSQL role.
type PGRoleTarget struct {
	Name      string            `json:"name"`
	Superuser *bool             `json:"superuser,omitempty"`
	Config    map[string]string `json:"config,omitempty"`
	MemberOf  []string          `json:"member_of,omitempty"`
}

// PostgresClusterTarget declares expected state for one PostgreSQL cluster.
type PostgresClusterTarget struct {
	Name                   string                       `json:"name"`
	PGVersion              int                          `json:"pg_version"`
	Port                   int                          `json:"port"`
	ServiceName            string                       `json:"service_name"`
	DataDirectory          string                       `json:"data_directory"`
	Description            string                       `json:"description,omitempty"`
	ConfDropins            []PGConfDropin               `json:"conf_dropins,omitempty"`
	HBARules               []PGHBARule                  `json:"hba_rules,omitempty"`
	ExpectedSuperusers     []string                     `json:"expected_superusers,omitempty"`
	ExpectedRoles          []PGRoleTarget               `json:"expected_roles,omitempty"`
	RoleConfigs            map[string]map[string]string `json:"role_configs,omitempty"`
	ForbiddenRoleGrants    []string                     `json:"forbidden_role_grants,omitempty"`
	AllowedRoleGrants      map[string][]string          `json:"allowed_role_grants,omitempty"`
	ExpectedRoleGrants     map[string][]string          `json:"expected_role_grants,omitempty"`
	ManagedAutoConfAllowed bool                         `json:"managed_auto_conf_allowed,omitempty"`
}

// PostgresTarget is the declarative PostgreSQL baseline.
type PostgresTarget struct {
	Clusters []PostgresClusterTarget `json:"clusters"`
}

// PGFileSettingRow represents one row from pg_file_settings.
type PGFileSettingRow struct {
	Name       string `json:"name"`
	Setting    string `json:"setting"`
	SourceFile string `json:"source_file"`
	Error      string `json:"error,omitempty"`
}

// PGHBAFileRuleRow represents one row from pg_hba_file_rules.
type PGHBAFileRuleRow struct {
	LineNumber string `json:"line_number"`
	Type       string `json:"type"`
	Database   string `json:"database"`
	UserName   string `json:"user_name"`
	Address    string `json:"address,omitempty"`
	Netmask    string `json:"netmask,omitempty"`
	AuthMethod string `json:"auth_method"`
	Error      string `json:"error,omitempty"`
}

// PGRoleActual represents one non-secret row from pg_roles.
type PGRoleActual struct {
	Name      string            `json:"name"`
	Superuser bool              `json:"superuser"`
	Config    map[string]string `json:"config,omitempty"`
}

// PGAuthMemberRow represents one row from pg_auth_members.
type PGAuthMemberRow struct {
	RoleName      string `json:"role_name"`
	MemberName    string `json:"member_name"`
	Grantor       string `json:"grantor"`
	AdminOption   bool   `json:"admin_option"`
	InheritOption bool   `json:"inherit_option"`
	SetOption     bool   `json:"set_option"`
}

// PostgresClusterActual holds the read-only observed state of one PostgreSQL cluster.
type PostgresClusterActual struct {
	Name         string                       `json:"name"`
	PGVersion    int                          `json:"pg_version,omitempty"`
	Port         int                          `json:"port,omitempty"`
	ServiceName  string                       `json:"service_name,omitempty"`
	ActiveState  string                       `json:"active_state,omitempty"`
	Reachable    bool                         `json:"reachable"`
	Error        string                       `json:"error,omitempty"`
	ConfList     []string                     `json:"conf_list,omitempty"`
	ConfFiles    map[string]map[string]string `json:"conf_files,omitempty"`
	HBALines     []string                     `json:"hba_lines,omitempty"`
	FileSettings []PGFileSettingRow           `json:"file_settings,omitempty"`
	HBAFileRules []PGHBAFileRuleRow           `json:"hba_file_rules,omitempty"`
	Roles        map[string]PGRoleActual      `json:"roles,omitempty"`
	AuthMembers  []PGAuthMemberRow            `json:"auth_members,omitempty"`
}

// PostgresSnapshot is the read-only snapshot for the postgres domain.
type PostgresSnapshot struct {
	Clusters []PostgresClusterActual `json:"clusters"`
}

// IsValidPGClusterName reports whether name is a valid PostgreSQL cluster identifier.
func IsValidPGClusterName(name string) bool {
	return pgClusterNameRe.MatchString(name)
}

// IsValidPGServiceName reports whether name is a valid systemd service unit name for PostgreSQL.
func IsValidPGServiceName(name string) bool {
	return pgServiceNameRe.MatchString(name)
}

// IsPGForbiddenSecretKey reports whether key is an inline secret setting key.
// password_encryption is a non-secret algorithm selector (e.g. scram-sha-256) and is permitted.
func IsPGForbiddenSecretKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "password_encryption" {
		return false
	}
	return pgSecretKeyRe.MatchString(lower)
}

// IsPGRedactedKey reports whether key's value must be redacted in diffs and snapshots.
func IsPGRedactedKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if lower == "password_encryption" {
		return false
	}
	if pgRedactedExactKeys[lower] {
		return true
	}
	return pgRedactedKeyRe.MatchString(lower)
}

// RedactPGSettingValue redacts sensitive setting keys or values containing secret literals.
func RedactPGSettingValue(key, val string) string {
	if IsPGRedactedKey(key) || pgSecretValueRe.MatchString(val) || HasSecret(val) {
		return "<redacted>"
	}
	return val
}

// MaskPGConfLine masks secret-bearing lines in PostgreSQL conf drop-in files.
func MaskPGConfLine(line string) string {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return line
	}
	key, val, ok := strings.Cut(trimmed, "=")
	if !ok {
		if pgSecretValueRe.MatchString(trimmed) || HasSecret(trimmed) {
			return "# <redacted>"
		}
		return line
	}
	k := strings.TrimSpace(key)
	v := strings.TrimSpace(val)
	if IsPGRedactedKey(k) || IsPGForbiddenSecretKey(k) || pgSecretValueRe.MatchString(v) || HasSecret(v) {
		return k + " = '<redacted>'"
	}
	return line
}

// MaskPGHBALine drops or masks pg_hba.conf lines containing secret literals.
func MaskPGHBALine(line string) string {
	if pgSecretValueRe.MatchString(line) || HasSecret(line) {
		return "# <redacted>"
	}
	return line
}

// NormalizePGBool normalizes PostgreSQL boolean spellings (on/true/yes vs off/false/no).
func NormalizePGBool(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "on", "true", "yes":
		return "on", true
	case "off", "false", "no":
		return "off", true
	default:
		return "", false
	}
}

func parsePGBytes(raw string) (int64, bool) {
	m := pgByteValRe.FindStringSubmatch(strings.ToUpper(strings.TrimSpace(raw)))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	var mult int64
	switch m[2] {
	case "B":
		mult = 1
	case "KB":
		mult = 1024
	case "MB":
		mult = 1024 * 1024
	case "GB":
		mult = 1024 * 1024 * 1024
	case "TB":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		return 0, false
	}
	if n > (1<<62)/mult {
		return 0, false
	}
	return n * mult, true
}

func parsePGDurationUS(raw string) (int64, bool) {
	m := pgDurationValRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(raw)))
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	var mult int64
	switch m[2] {
	case "us":
		mult = 1
	case "ms":
		mult = 1_000
	case "s":
		mult = 1_000_000
	case "min":
		mult = 60_000_000
	case "h":
		mult = 3_600_000_000
	case "d":
		mult = 86_400_000_000
	default:
		return 0, false
	}
	if n > (1<<62)/mult {
		return 0, false
	}
	return n * mult, true
}

// NormalizePGGUCValue strips outer quotes and normalizes PostgreSQL booleans.
func NormalizePGGUCValue(raw string) string {
	text := strings.TrimSpace(raw)
	if len(text) >= 2 && text[0] == '\'' && text[len(text)-1] == '\'' {
		text = strings.ReplaceAll(text[1:len(text)-1], "''", "'")
	} else if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
		text = text[1 : len(text)-1]
	}
	if b, ok := NormalizePGBool(text); ok {
		return b
	}
	return text
}

// PGGUCValuesEqual compares two PostgreSQL GUC values with boolean, byte-unit, and duration-unit normalization.
func PGGUCValuesEqual(expected, actual string) bool {
	e := NormalizePGGUCValue(expected)
	a := NormalizePGGUCValue(actual)
	if e == a {
		return true
	}
	if eb, eok := parsePGBytes(e); eok {
		if ab, aok := parsePGBytes(a); aok {
			return eb == ab
		}
	}
	if ed, eok := parsePGDurationUS(e); eok {
		if ad, aok := parsePGDurationUS(a); aok {
			return ed == ad
		}
	}
	return false
}

// ParsePGConfText parses PostgreSQL .conf key = value pairs (last value wins, ignoring comments).
func ParsePGConfText(text string) map[string]string {
	parsed := make(map[string]string)
	for _, rawLine := range strings.Split(text, "\n") {
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" || strings.HasPrefix(stripped, "#") {
			continue
		}
		inQuote := false
		cut := len(stripped)
		for i := 0; i < len(stripped); i++ {
			ch := stripped[i]
			if ch == '\'' {
				if inQuote && i+1 < len(stripped) && stripped[i+1] == '\'' {
					i++
					continue
				}
				inQuote = !inQuote
			} else if ch == '#' && !inQuote {
				cut = i
				break
			}
		}
		body := strings.TrimSpace(stripped[:cut])
		if body == "" {
			continue
		}
		key, val, ok := strings.Cut(body, "=")
		if !ok {
			continue
		}
		parsed[strings.ToLower(strings.TrimSpace(key))] = NormalizePGGUCValue(val)
	}
	return parsed
}

// ParsePGHBALines normalizes non-comment pg_hba.conf lines preserving rule order.
func ParsePGHBALines(text string) []string {
	var rules []string
	for _, rawLine := range strings.Split(text, "\n") {
		body, _, _ := strings.Cut(rawLine, "#")
		body = strings.TrimSpace(body)
		if body == "" {
			continue
		}
		rules = append(rules, strings.Join(strings.Fields(body), " "))
	}
	return rules
}

// SplitPGRolConfig parses PostgreSQL array_to_string(rolconfig, ';') respecting double quotes.
func SplitPGRolConfig(raw string) map[string]string {
	out := make(map[string]string)
	if strings.TrimSpace(raw) == "" {
		return out
	}
	var entries []string
	var buf strings.Builder
	inQuotes := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '"' {
			inQuotes = !inQuotes
			buf.WriteByte(ch)
		} else if ch == ';' && !inQuotes {
			if tok := strings.TrimSpace(buf.String()); tok != "" {
				entries = append(entries, tok)
			}
			buf.Reset()
		} else {
			buf.WriteByte(ch)
		}
	}
	if tail := strings.TrimSpace(buf.String()); tail != "" {
		entries = append(entries, tail)
	}
	for _, entry := range entries {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = NormalizePGGUCValue(v)
	}
	return out
}

func hasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func isCanonicalAbsPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." {
			return false
		}
	}
	return path.Clean(p) == p
}

// ValidatePostgres validates declarative PostgreSQL clusters, drop-ins, HBA rules, and secret hygiene.
func ValidatePostgres(target *PostgresTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainPostgres, Target: t, Message: msg})
	}

	seenNames := make(map[string]bool, len(target.Clusters))
	seenPorts := make(map[int]bool, len(target.Clusters))

	for _, c := range target.Clusters {
		label := c.Name
		if label == "" {
			label = "<empty>"
		}
		if !IsValidPGClusterName(c.Name) {
			add(label, fmt.Sprintf("invalid cluster name %q", c.Name))
		} else if seenNames[c.Name] {
			add(label, fmt.Sprintf("duplicate cluster name %q", c.Name))
		}
		seenNames[c.Name] = true

		if c.PGVersion < 16 || c.PGVersion > 20 {
			add(label, fmt.Sprintf("pg_version %d out of supported range 16..20", c.PGVersion))
		}
		if c.Port < 1 || c.Port > 65535 {
			add(label, fmt.Sprintf("port %d must be in 1..65535", c.Port))
		} else if seenPorts[c.Port] {
			add(label, fmt.Sprintf("duplicate port %d", c.Port))
		}
		seenPorts[c.Port] = true

		if strings.TrimSpace(c.ServiceName) == "" || !IsValidPGServiceName(c.ServiceName) {
			add(label, fmt.Sprintf("invalid service_name %q", c.ServiceName))
		}
		if !isCanonicalAbsPath(c.DataDirectory) {
			add(label, fmt.Sprintf("data_directory must be a canonical absolute path, got %q", c.DataDirectory))
		}

		seenFiles := make(map[string]bool, len(c.ConfDropins))
		for _, d := range c.ConfDropins {
			dLabel := fmt.Sprintf("%s/%s", label, d.Filename)
			if !pgConfFilenameRe.MatchString(d.Filename) || strings.Contains(d.Filename, "/") || strings.Contains(d.Filename, "..") {
				add(dLabel, fmt.Sprintf("invalid conf drop-in filename %q", d.Filename))
			} else if seenFiles[d.Filename] {
				add(dLabel, fmt.Sprintf("duplicate conf drop-in filename %q", d.Filename))
			}
			seenFiles[d.Filename] = true
			if len(d.Settings) == 0 {
				add(dLabel, "conf drop-in settings must not be empty")
			}
			for k, v := range d.Settings {
				if hasControlChars(k) || !pgSettingKeyRe.MatchString(k) {
					add(dLabel, fmt.Sprintf("invalid setting key %q", k))
				}
				if hasControlChars(v) {
					add(dLabel, fmt.Sprintf("setting %q contains forbidden control character", k))
				}
				// Reject inline secrets while permitting password_encryption enum and path/command keys without secret literals.
				if strings.EqualFold(strings.TrimSpace(k), "password_encryption") {
					norm := strings.ToLower(NormalizePGGUCValue(v))
					if norm != "scram-sha-256" && norm != "md5" {
						add(dLabel, fmt.Sprintf("setting %q must be 'scram-sha-256' or 'md5', got %q", k, Redact(v)))
					}
					continue
				}
				if IsPGForbiddenSecretKey(k) {
					add(dLabel, fmt.Sprintf("inline secret setting key %q is forbidden in conf_dropins", k))
					continue
				}
				if pgSecretValueRe.MatchString(v) || HasSecret(v) {
					add(dLabel, fmt.Sprintf("setting %q contains inline secret material", k))
				}
			}
		}

		for idx, h := range c.HBARules {
			hLabel := fmt.Sprintf("%s/hba[%d]", label, idx)
			if !pgHBATypes[h.Type] {
				add(hLabel, fmt.Sprintf("invalid HBA type %q", h.Type))
			}
			if h.Database == "" || h.User == "" || h.Method == "" {
				add(hLabel, "database, user, and method are required")
			}
			if h.Type != "local" && h.Address == "" {
				add(hLabel, fmt.Sprintf("address is required for HBA type %q", h.Type))
			}
			for name, val := range map[string]string{
				"database": h.Database,
				"user":     h.User,
				"address":  h.Address,
				"method":   h.Method,
			} {
				if val == "" {
					continue
				}
				if hasControlChars(val) || strings.ContainsAny(val, " \t#") {
					add(hLabel, fmt.Sprintf("field %s must not contain whitespace, control chars, or '#'", name))
				}
				if pgSecretValueRe.MatchString(val) || HasSecret(val) {
					add(hLabel, fmt.Sprintf("field %s contains inline secret material", name))
				}
			}
			if pgSecretValueRe.MatchString(h.Comment) || HasSecret(h.Comment) {
				add(hLabel, "comment contains inline secret material")
			}
		}

		for _, s := range c.ExpectedSuperusers {
			if !pgRoleNameRe.MatchString(s) {
				add(label, fmt.Sprintf("invalid expected_superusers role name %q", s))
			}
		}
		for _, r := range c.ExpectedRoles {
			if !pgRoleNameRe.MatchString(r.Name) {
				add(label, fmt.Sprintf("invalid expected_roles name %q", r.Name))
			}
			for _, m := range r.MemberOf {
				if !pgRoleNameRe.MatchString(m) {
					add(label, fmt.Sprintf("role %s: invalid member_of role name %q", r.Name, m))
				}
			}
			for k, v := range r.Config {
				if !pgSettingKeyRe.MatchString(k) {
					add(label, fmt.Sprintf("role %s: invalid config key %q", r.Name, k))
				}
				if strings.EqualFold(strings.TrimSpace(k), "password_encryption") {
					norm := strings.ToLower(NormalizePGGUCValue(v))
					if norm != "scram-sha-256" && norm != "md5" {
						add(label, fmt.Sprintf("role %s: config key %q must be 'scram-sha-256' or 'md5'", r.Name, k))
					}
					continue
				}
				if IsPGForbiddenSecretKey(k) || pgSecretValueRe.MatchString(v) || HasSecret(v) {
					add(label, fmt.Sprintf("role %s: config key %q contains forbidden secret material", r.Name, k))
				}
			}
		}
		for roleName, cfg := range c.RoleConfigs {
			if !pgRoleNameRe.MatchString(roleName) {
				add(label, fmt.Sprintf("invalid role_configs role name %q", roleName))
			}
			for k, v := range cfg {
				if !pgSettingKeyRe.MatchString(k) {
					add(label, fmt.Sprintf("role_configs.%s: invalid setting key %q", roleName, k))
				}
				if strings.EqualFold(strings.TrimSpace(k), "password_encryption") {
					norm := strings.ToLower(NormalizePGGUCValue(v))
					if norm != "scram-sha-256" && norm != "md5" {
						add(label, fmt.Sprintf("role_configs.%s: setting %q must be 'scram-sha-256' or 'md5'", roleName, k))
					}
					continue
				}
				if IsPGForbiddenSecretKey(k) || pgSecretValueRe.MatchString(v) || HasSecret(v) {
					add(label, fmt.Sprintf("role_configs.%s: setting %q contains forbidden secret material", roleName, k))
				}
			}
		}
		for _, fg := range c.ForbiddenRoleGrants {
			if !pgRoleNameRe.MatchString(fg) {
				add(label, fmt.Sprintf("invalid forbidden_role_grants role name %q", fg))
			}
		}
		for role, members := range c.AllowedRoleGrants {
			if !pgRoleNameRe.MatchString(role) {
				add(label, fmt.Sprintf("invalid allowed_role_grants role name %q", role))
			}
			for _, m := range members {
				if !pgRoleNameRe.MatchString(m) {
					add(label, fmt.Sprintf("allowed_role_grants.%s: invalid member %q", role, m))
				}
			}
		}
		for role, members := range c.ExpectedRoleGrants {
			if !pgRoleNameRe.MatchString(role) {
				add(label, fmt.Sprintf("invalid expected_role_grants role name %q", role))
			}
			for _, m := range members {
				if !pgRoleNameRe.MatchString(m) {
					add(label, fmt.Sprintf("expected_role_grants.%s: invalid member %q", role, m))
				}
			}
		}
	}

	return issues
}

// ComparePostgres compares declared PostgreSQL clusters against a live read-only snapshot.
func ComparePostgres(target *PostgresTarget, actual *PostgresSnapshot) DomainResult {
	res := DomainResult{Domain: DomainPostgres, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "postgres", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	actMap := make(map[string]PostgresClusterActual, len(actual.Clusters))
	for _, c := range actual.Clusters {
		actMap[c.Name] = c
	}

	for _, exp := range target.Clusters {
		act, ok := actMap[exp.Name]
		if !ok {
			addDiff(&res, "clusters", exp.Name, "present", "missing", "present", "<missing>")
			continue
		}
		if !act.Reachable || act.Error != "" {
			msg := act.Error
			if msg == "" {
				msg = "unreachable"
			}
			addDiff(&res, "clusters", exp.Name, "reachable", "failed", "reachable", Redact(msg))
			continue
		}
		if act.ActiveState != "" && act.ActiveState != "active" {
			addDiff(&res, "clusters", exp.Name, "service_state", "failed", "active", act.ActiveState)
		}

		// 1. conf.d drop-in files
		declaredDropins := make(map[string]bool, len(exp.ConfDropins))
		for _, dropin := range exp.ConfDropins {
			declaredDropins[dropin.Filename] = true
			liveSettings, exists := act.ConfFiles[dropin.Filename]
			if !exists {
				addDiff(&res, "conf_dropins", exp.Name+"/"+dropin.Filename, "present", "missing", "present", "<missing>")
				continue
			}
			for _, k := range slices.Sorted(maps.Keys(dropin.Settings)) {
				expVal := dropin.Settings[k]
				gotVal, found := liveSettings[strings.ToLower(k)]
				targetName := exp.Name + "/" + dropin.Filename
				if !found {
					addDiff(&res, "conf_settings", targetName, k, "missing", RedactPGSettingValue(k, expVal), "<missing>")
					continue
				}
				if gotVal == "<redacted>" && IsPGRedactedKey(k) && expVal != "" {
					res.Matched++
					continue
				}
				if !PGGUCValuesEqual(expVal, gotVal) {
					addDiff(&res, "conf_settings", targetName, k, "drifted", RedactPGSettingValue(k, expVal), RedactPGSettingValue(k, gotVal))
					continue
				}
				res.Matched++
			}
			expLower := make(map[string]bool, len(dropin.Settings))
			for k := range dropin.Settings {
				expLower[strings.ToLower(k)] = true
			}
			for _, liveKey := range slices.Sorted(maps.Keys(liveSettings)) {
				if !expLower[liveKey] {
					addDiff(&res, "conf_settings", exp.Name+"/"+dropin.Filename, liveKey, "unexpected", "<absent>", RedactPGSettingValue(liveKey, liveSettings[liveKey]))
				}
			}
		}
		liveDropins := make(map[string]bool, len(act.ConfList)+len(act.ConfFiles))
		for _, name := range act.ConfList {
			if strings.HasSuffix(name, ".conf") {
				liveDropins[name] = true
			}
		}
		for name := range act.ConfFiles {
			if strings.HasSuffix(name, ".conf") {
				liveDropins[name] = true
			}
		}
		for _, extra := range slices.Sorted(maps.Keys(liveDropins)) {
			if !declaredDropins[extra] {
				addDiff(&res, "conf_dropins", exp.Name+"/"+extra, "present", "unexpected", "<absent>", "present")
			}
		}

		// 2. pg_file_settings parse errors & postgresql.auto.conf overrides
		for _, row := range act.FileSettings {
			if row.Error != "" {
				addDiff(&res, "file_settings", exp.Name+"/"+row.SourceFile+":"+row.Name, "error", "failed", "", Redact(row.Error))
			}
			if !exp.ManagedAutoConfAllowed && strings.HasSuffix(row.SourceFile, "/postgresql.auto.conf") {
				addDiff(&res, "auto_conf", exp.Name+"/"+row.Name, "source_file", "drifted", "managed_in_conf_d", RedactPGSettingValue(row.Name, row.Setting))
			}
		}

		// 3. pg_hba_file_rules parse errors
		for _, row := range act.HBAFileRules {
			if row.Error != "" {
				addDiff(&res, "hba_errors", exp.Name+"/line:"+row.LineNumber, "error", "failed", "", Redact(row.Error))
			}
		}

		// 4. pg_hba.conf normalized order-sensitive rules
		if len(exp.HBARules) > 0 {
			expLines := make([]string, len(exp.HBARules))
			for i, r := range exp.HBARules {
				expLines[i] = r.CanonicalLine()
			}
			if !slices.Equal(expLines, act.HBALines) {
				maxLen := max(len(expLines), len(act.HBALines))
				for i := range maxLen {
					ev := "<absent>"
					if i < len(expLines) {
						ev = expLines[i]
					}
					av := "<missing>"
					if i < len(act.HBALines) {
						av = act.HBALines[i]
					}
					if ev != av {
						addDiff(&res, "hba_rules", fmt.Sprintf("%s/rule[%d]", exp.Name, i+1), "rule", "drifted", ev, av)
					}
				}
			} else {
				res.Matched += len(expLines)
			}
		}

		// 5. Role configs (from both role_configs and expected_roles)
		expectedSupers := make(map[string]bool)
		if len(exp.ExpectedSuperusers) > 0 {
			for _, s := range exp.ExpectedSuperusers {
				expectedSupers[s] = true
			}
		} else {
			expectedSupers["postgres"] = true
		}

		for _, roleName := range slices.Sorted(maps.Keys(exp.RoleConfigs)) {
			expCfg := exp.RoleConfigs[roleName]
			liveRole, exists := act.Roles[roleName]
			if !exists {
				addDiff(&res, "roles", exp.Name+"/"+roleName, "present", "missing", "present", "<missing>")
				continue
			}
			compareRoleConfig(&res, exp.Name, roleName, expCfg, liveRole.Config)
		}

		memberSet := make(map[string]map[string]bool)
		for _, m := range act.AuthMembers {
			if memberSet[m.MemberName] == nil {
				memberSet[m.MemberName] = make(map[string]bool)
			}
			memberSet[m.MemberName][m.RoleName] = true
		}

		for _, er := range exp.ExpectedRoles {
			liveRole, exists := act.Roles[er.Name]
			if !exists {
				addDiff(&res, "roles", exp.Name+"/"+er.Name, "present", "missing", "present", "<missing>")
				continue
			}
			if er.Superuser != nil && liveRole.Superuser != *er.Superuser {
				addDiff(&res, "roles", exp.Name+"/"+er.Name, "superuser", "policy_violation",
					strconv.FormatBool(*er.Superuser), strconv.FormatBool(liveRole.Superuser))
			}
			if len(er.Config) > 0 {
				compareRoleConfig(&res, exp.Name, er.Name, er.Config, liveRole.Config)
			}
			for _, group := range er.MemberOf {
				if !memberSet[er.Name][group] {
					addDiff(&res, "role_members", exp.Name+"/"+group+"->"+er.Name, "member", "missing", "present", "<missing>")
				} else {
					res.Matched++
				}
			}
		}

		// 5b. Unexpected superusers
		for _, roleName := range slices.Sorted(maps.Keys(act.Roles)) {
			liveRole := act.Roles[roleName]
			if liveRole.Superuser && !expectedSupers[roleName] {
				addDiff(&res, "superusers", exp.Name+"/"+roleName, "superuser", "policy_violation", "false", "true")
			}
		}

		// 6. pg_auth_members forbidden & expected grants
		forbiddenSet := make(map[string]bool, len(exp.ForbiddenRoleGrants))
		for _, fg := range exp.ForbiddenRoleGrants {
			forbiddenSet[fg] = true
		}
		allowedMap := make(map[string]map[string]bool, len(exp.AllowedRoleGrants))
		for role, members := range exp.AllowedRoleGrants {
			m := make(map[string]bool, len(members))
			for _, member := range members {
				m[member] = true
			}
			allowedMap[role] = m
		}
		expectedMap := make(map[string]map[string]bool, len(exp.ExpectedRoleGrants))
		for role, members := range exp.ExpectedRoleGrants {
			m := make(map[string]bool, len(members))
			for _, member := range members {
				m[member] = true
			}
			expectedMap[role] = m
		}
		for _, grant := range act.AuthMembers {
			if forbiddenSet[grant.RoleName] && !allowedMap[grant.RoleName][grant.MemberName] {
				addDiff(&res, "role_grants", exp.Name+"/"+grant.RoleName+"->"+grant.MemberName, "grant", "policy_violation", "revoked", "granted_by="+grant.Grantor)
			}
			if members, hasAllowlist := expectedMap[grant.RoleName]; hasAllowlist && !members[grant.MemberName] {
				addDiff(&res, "role_grants", exp.Name+"/"+grant.RoleName+"->"+grant.MemberName, "grant", "unexpected", "not_in_allowlist", "granted_by="+grant.Grantor)
			}
		}
	}

	res.ComputeStatus()
	return res
}

func compareRoleConfig(res *DomainResult, cluster, role string, expected, actual map[string]string) {
	allKeys := make(map[string]bool, len(expected)+len(actual))
	for k := range expected {
		allKeys[k] = true
	}
	for k := range actual {
		allKeys[k] = true
	}
	for _, k := range slices.Sorted(maps.Keys(allKeys)) {
		ev, eok := expected[k]
		av, aok := actual[k]
		if !eok {
			addDiff(res, "role_configs", cluster+"/"+role, k, "unexpected", "<unset>", RedactPGSettingValue(k, av))
			continue
		}
		if !aok {
			addDiff(res, "role_configs", cluster+"/"+role, k, "missing", RedactPGSettingValue(k, ev), "<unset>")
			continue
		}
		if !PGGUCValuesEqual(ev, av) {
			addDiff(res, "role_configs", cluster+"/"+role, k, "drifted", RedactPGSettingValue(k, ev), RedactPGSettingValue(k, av))
			continue
		}
		res.Matched++
	}
}
