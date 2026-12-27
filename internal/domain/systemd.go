package domain

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	memRe            = regexp.MustCompile(`^([0-9]+)\s*([BKMGT]?)$`)
	durationPartRe   = regexp.MustCompile(`([0-9]+)\s*(usec|msec|min|sec|us|ms|hr|s|m|h|d)?`)
	unitNameRe       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]*\.(?:service|slice|timer)$`)
	failedUnitNameRe = regexp.MustCompile(`^(?:[A-Za-z0-9@._:-]|\\x[0-9a-fA-F]{2})+\.(?:service|slice|timer|mount|automount|socket|swap|path|target|scope|device)$`)
)

// SystemdShowProperties is the fixed property list passed to `systemctl show`.
var SystemdShowProperties = []string{
	"LoadState",
	"UnitFileState",
	"ActiveState",
	"SubState",
	"OnFailure",
	"Slice",
	"CPUWeight",
	"IOWeight",
	"MemoryLow",
	"MemoryHigh",
	"MemoryMax",
	"MemorySwapMax",
	"TasksMax",
	"TimeoutStopUSec",
	"Nice",
	"StateDirectory",
	"Environment",
	"Persistent",
	"RandomizedDelayUSec",
	"TimersCalendar",
	"TimersMonotonic",
	"CPUAccounting",
	"IOAccounting",
	"MemoryAccounting",
	"Restart",
	"NoNewPrivileges",
	"PrivateDevices",
	"ProtectKernelTunables",
	"ProtectKernelModules",
	"ProtectKernelLogs",
	"ProtectClock",
	"ProtectHostname",
	"ProtectControlGroups",
	"RestrictNamespaces",
	"RestrictRealtime",
	"RestrictSUIDSGID",
	"LockPersonality",
	"SystemCallArchitectures",
	"RestrictAddressFamilies",
}

// SecurityProfileExpected maps Wave 3H security profiles to expected systemd properties.
var SecurityProfileExpected = map[string]map[string]string{
	"none": {},
	"batch-guarded": {
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectClock":            "yes",
		"ProtectHostname":         "yes",
		"RestrictRealtime":        "yes",
		"LockPersonality":         "yes",
		"SystemCallArchitectures": "native",
	},
	"edge-nginx": {
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"ProtectClock":            "yes",
		"ProtectHostname":         "yes",
		"RestrictNamespaces":      "yes",
		"RestrictRealtime":        "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"SystemCallArchitectures": "native",
	},
	"metrics-reader": {
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"ProtectHostname":         "yes",
		"RestrictNamespaces":      "yes",
		"RestrictRealtime":        "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"SystemCallArchitectures": "native",
	},
	"strict-app": {
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"ProtectClock":            "yes",
		"ProtectHostname":         "yes",
		"RestrictNamespaces":      "yes",
		"RestrictRealtime":        "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"SystemCallArchitectures": "native",
	},
	"tunnel-ssh": {
		"PrivateDevices":          "yes",
		"ProtectKernelTunables":   "yes",
		"ProtectKernelModules":    "yes",
		"ProtectKernelLogs":       "yes",
		"ProtectControlGroups":    "yes",
		"ProtectClock":            "yes",
		"ProtectHostname":         "yes",
		"RestrictNamespaces":      "yes",
		"RestrictRealtime":        "yes",
		"RestrictSUIDSGID":        "yes",
		"LockPersonality":         "yes",
		"SystemCallArchitectures": "native",
	},
}

// SystemdSlice describes a declarative systemd slice baseline.
type SystemdSlice struct {
	Name             string `json:"name"`
	CPUWeight        int    `json:"cpu_weight,omitempty"`
	IOWeight         int    `json:"io_weight,omitempty"`
	MemoryLow        string `json:"memory_low,omitempty"`
	MemoryHigh       string `json:"memory_high,omitempty"`
	MemoryMax        string `json:"memory_max,omitempty"`
	MemorySwapMax    string `json:"memory_swap_max,omitempty"`
	CPUAccounting    *bool  `json:"cpu_accounting,omitempty"`
	IOAccounting     *bool  `json:"io_accounting,omitempty"`
	MemoryAccounting *bool  `json:"memory_accounting,omitempty"`
}

// SystemdUnit describes a declarative systemd unit baseline.
type SystemdUnit struct {
	Name                    string            `json:"name"`
	LoadState               string            `json:"load_state,omitempty"`
	UnitFileState           string            `json:"unit_file_state,omitempty"`
	OnFailure               string            `json:"on_failure,omitempty"`
	Slice                   string            `json:"slice,omitempty"`
	ManageSlice             *bool             `json:"manage_slice,omitempty"`
	ManageRestart           *bool             `json:"manage_restart,omitempty"`
	ManageNoNewPrivileges   *bool             `json:"manage_no_new_privileges,omitempty"`
	CPUWeight               int               `json:"cpu_weight,omitempty"`
	IOWeight                int               `json:"io_weight,omitempty"`
	MemoryHigh              string            `json:"memory_high,omitempty"`
	MemoryMax               string            `json:"memory_max,omitempty"`
	MemorySwapMax           string            `json:"memory_swap_max,omitempty"`
	TasksMax                int               `json:"tasks_max,omitempty"`
	TimeoutStopSec          string            `json:"timeout_stop_sec,omitempty"`
	Nice                    *int              `json:"nice,omitempty"`
	StateDirectory          string            `json:"state_directory,omitempty"`
	Environment             map[string]string `json:"environment,omitempty"`
	OnCalendar              string            `json:"on_calendar,omitempty"`
	Persistent              *bool             `json:"persistent,omitempty"`
	RandomizedDelaySec      string            `json:"randomized_delay_sec,omitempty"`
	OnBootSec               string            `json:"on_boot_sec,omitempty"`
	OnUnitActiveSec         string            `json:"on_unit_active_sec,omitempty"`
	Restart                 string            `json:"restart,omitempty"`
	ActiveState             string            `json:"active_state,omitempty"`
	SubState                string            `json:"sub_state,omitempty"`
	NoNewPrivileges         *bool             `json:"no_new_privileges,omitempty"`
	SecurityProfile         string            `json:"security_profile,omitempty"`
	PrivateDevices          *bool             `json:"private_devices,omitempty"`
	ProtectKernelTunables   *bool             `json:"protect_kernel_tunables,omitempty"`
	ProtectKernelModules    *bool             `json:"protect_kernel_modules,omitempty"`
	ProtectKernelLogs       *bool             `json:"protect_kernel_logs,omitempty"`
	ProtectClock            *bool             `json:"protect_clock,omitempty"`
	ProtectHostname         *bool             `json:"protect_hostname,omitempty"`
	RestrictRealtime        *bool             `json:"restrict_realtime,omitempty"`
	LockPersonality         *bool             `json:"lock_personality,omitempty"`
	SystemCallArchitectures string            `json:"system_call_architectures,omitempty"`
	RestrictAddressFamilies string            `json:"restrict_address_families,omitempty"`
}

// SystemdTarget is the declarative systemd baseline.
type SystemdTarget struct {
	Slices []SystemdSlice `json:"slices"`
	Units  []SystemdUnit  `json:"units"`
}

// SystemdUnitActual holds properties collected from `systemctl show`.
type SystemdUnitActual struct {
	Name       string            `json:"name"`
	Properties map[string]string `json:"properties"`
}

// SystemdSnapshot is the read-only snapshot for systemd.
type SystemdSnapshot struct {
	FailedUnits []string            `json:"failed_units"`
	Units       []SystemdUnitActual `json:"units"`
}

// IsValidUnitName validates a managed systemd unit name (.service, .slice, .timer).
func IsValidUnitName(name string) bool {
	return unitNameRe.MatchString(name)
}

// IsValidFailedUnitName validates any systemd unit reported by `systemctl --failed`,
// including mount/socket/swap/path/target/scope/device units and \xHH escapes.
func IsValidFailedUnitName(name string) bool {
	return failedUnitNameRe.MatchString(name)
}

// ParseIECBytes parses systemd IEC memory sizes (e.g. "256M", "6G", "0") into bytes.
// It returns (0, true, nil) for "infinity".
func ParseIECBytes(raw string) (bytes int64, infinity bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false, fmt.Errorf("empty memory value")
	}
	if strings.EqualFold(s, "infinity") {
		return 0, true, nil
	}
	m := memRe.FindStringSubmatch(strings.ToUpper(s))
	if m == nil {
		return 0, false, fmt.Errorf("invalid IEC memory value %q", raw)
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || n < 0 {
		return 0, false, fmt.Errorf("memory value overflow %q", raw)
	}
	var mult int64 = 1
	switch m[2] {
	case "", "B":
		mult = 1
	case "K":
		mult = 1024
	case "M":
		mult = 1024 * 1024
	case "G":
		mult = 1024 * 1024 * 1024
	case "T":
		mult = 1024 * 1024 * 1024 * 1024
	}
	if n > (1<<62)/mult {
		return 0, false, fmt.Errorf("memory value overflow %q", raw)
	}
	return n * mult, false, nil
}

// ParseSystemdDurationUS parses systemd durations (e.g. "30s", "2min", "1500ms") into microseconds.
func ParseSystemdDurationUS(raw string) (int64, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	matches := durationPartRe.FindAllStringSubmatch(s, -1)
	if len(matches) == 0 {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	var total int64
	consumed := 0
	for _, m := range matches {
		consumed += len(m[0])
		n, err := strconv.ParseInt(m[1], 10, 64)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration number in %q", raw)
		}
		var mult int64
		switch m[2] {
		case "us", "usec":
			mult = 1
		case "ms", "msec":
			mult = 1_000
		case "", "s", "sec":
			mult = 1_000_000
		case "m", "min":
			mult = 60_000_000
		case "h", "hr":
			mult = 3_600_000_000
		case "d":
			mult = 86_400_000_000
		default:
			return 0, fmt.Errorf("unknown duration unit %q", m[2])
		}
		total += n * mult
	}
	// Verify the entire stripped string was consumed so trailing garbage fails.
	stripped := strings.ReplaceAll(s, " ", "")
	if consumed < len(stripped) {
		return 0, fmt.Errorf("invalid duration %q", raw)
	}
	return total, nil
}

func normalizeBool(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "yes", "true", "1", "on":
		return "yes", true
	case "no", "false", "0", "off":
		return "no", true
	default:
		return "", false
	}
}

func boolStr(v bool) string {
	if v {
		return "yes"
	}
	return "no"
}

func validateMemoryPair(highRaw, maxRaw, swapRaw string, add func(string)) {
	var hasHigh, hasMax bool
	var highBytes, maxBytes int64
	if strings.TrimSpace(highRaw) != "" {
		b, inf, err := ParseIECBytes(highRaw)
		if err != nil {
			add(fmt.Sprintf("invalid memory_high %q: %v", highRaw, err))
		} else if !inf {
			highBytes = b
			hasHigh = true
		}
	}
	if strings.TrimSpace(maxRaw) != "" {
		b, inf, err := ParseIECBytes(maxRaw)
		if err != nil {
			add(fmt.Sprintf("invalid memory_max %q: %v", maxRaw, err))
		} else if !inf {
			maxBytes = b
			hasMax = true
		}
	}
	if hasHigh && hasMax && highBytes >= maxBytes {
		add(fmt.Sprintf("memory_high (%s = %d B) must be strictly less than memory_max (%s = %d B)",
			highRaw, highBytes, maxRaw, maxBytes))
	}
	if strings.TrimSpace(swapRaw) != "" {
		if _, _, err := ParseIECBytes(swapRaw); err != nil {
			add(fmt.Sprintf("invalid memory_swap_max %q: %v", swapRaw, err))
		}
	}
}

// ValidateSystemd validates declarative slices and units.
func ValidateSystemd(target *SystemdTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainSystemd, Target: t, Message: msg})
	}

	seenSlices := make(map[string]bool, len(target.Slices))
	for _, s := range target.Slices {
		if !IsValidUnitName(s.Name) || !strings.HasSuffix(s.Name, ".slice") {
			add(s.Name, "invalid slice name")
		}
		if seenSlices[s.Name] {
			add(s.Name, "duplicate slice name")
		}
		seenSlices[s.Name] = true
		if s.CPUWeight != 0 && (s.CPUWeight < 1 || s.CPUWeight > 10000) {
			add(s.Name, fmt.Sprintf("cpu_weight %d out of range 1..10000", s.CPUWeight))
		}
		if s.IOWeight != 0 && (s.IOWeight < 1 || s.IOWeight > 10000) {
			add(s.Name, fmt.Sprintf("io_weight %d out of range 1..10000", s.IOWeight))
		}
		if strings.TrimSpace(s.MemoryLow) != "" {
			if _, _, err := ParseIECBytes(s.MemoryLow); err != nil {
				add(s.Name, fmt.Sprintf("invalid memory_low %q: %v", s.MemoryLow, err))
			}
		}
		validateMemoryPair(s.MemoryHigh, s.MemoryMax, s.MemorySwapMax, func(msg string) {
			add(s.Name, msg)
		})
	}

	seenUnits := make(map[string]bool, len(target.Units))
	for _, u := range target.Units {
		if !IsValidUnitName(u.Name) {
			add(u.Name, "invalid unit name")
		}
		if seenUnits[u.Name] {
			add(u.Name, "duplicate unit name")
		}
		seenUnits[u.Name] = true
		if u.CPUWeight != 0 && (u.CPUWeight < 1 || u.CPUWeight > 10000) {
			add(u.Name, fmt.Sprintf("cpu_weight %d out of range 1..10000", u.CPUWeight))
		}
		if u.IOWeight != 0 && (u.IOWeight < 1 || u.IOWeight > 10000) {
			add(u.Name, fmt.Sprintf("io_weight %d out of range 1..10000", u.IOWeight))
		}
		if u.TasksMax < 0 {
			add(u.Name, fmt.Sprintf("tasks_max must be >= 0, got %d", u.TasksMax))
		}
		if strings.TrimSpace(u.TimeoutStopSec) != "" {
			if _, err := ParseSystemdDurationUS(u.TimeoutStopSec); err != nil {
				add(u.Name, fmt.Sprintf("invalid timeout_stop_sec %q: %v", u.TimeoutStopSec, err))
			}
		}
		if u.Nice != nil && (*u.Nice < -20 || *u.Nice > 19) {
			add(u.Name, fmt.Sprintf("nice %d out of range -20..19", *u.Nice))
		}
		for _, k := range slices.Sorted(maps.Keys(u.Environment)) {
			if strings.TrimSpace(k) == "" {
				add(u.Name, "environment key must be non-empty")
				continue
			}
			if IsSensitiveKey(k) {
				add(u.Name, fmt.Sprintf("sensitive environment key %q is forbidden", k))
				continue
			}
			if HasSecret(u.Environment[k]) {
				add(u.Name, fmt.Sprintf("environment key %q contains secret literal", k))
			}
		}
		if strings.TrimSpace(u.RandomizedDelaySec) != "" {
			if _, err := ParseSystemdDurationUS(u.RandomizedDelaySec); err != nil {
				add(u.Name, fmt.Sprintf("invalid randomized_delay_sec %q: %v", u.RandomizedDelaySec, err))
			}
		}
		if strings.TrimSpace(u.OnBootSec) != "" {
			if _, err := ParseSystemdDurationUS(u.OnBootSec); err != nil {
				add(u.Name, fmt.Sprintf("invalid on_boot_sec %q: %v", u.OnBootSec, err))
			}
		}
		if strings.TrimSpace(u.OnUnitActiveSec) != "" {
			if _, err := ParseSystemdDurationUS(u.OnUnitActiveSec); err != nil {
				add(u.Name, fmt.Sprintf("invalid on_unit_active_sec %q: %v", u.OnUnitActiveSec, err))
			}
		}
		if u.SecurityProfile != "" {
			if _, ok := SecurityProfileExpected[u.SecurityProfile]; !ok {
				add(u.Name, fmt.Sprintf("unknown security_profile %q", u.SecurityProfile))
			}
		}
		validateMemoryPair(u.MemoryHigh, u.MemoryMax, u.MemorySwapMax, func(msg string) {
			add(u.Name, msg)
		})
	}

	return issues
}

// ParseSystemctlShow parses blank-line-separated `systemctl show` output blocks.
func ParseSystemctlShow(text string) []SystemdUnitActual {
	var out []SystemdUnitActual
	cur := make(map[string]string)
	flush := func() {
		if len(cur) == 0 {
			return
		}
		name := cur["Id"]
		if name == "" {
			cur = make(map[string]string)
			return
		}
		props := maps.Clone(cur)
		delete(props, "Id")
		out = append(out, SystemdUnitActual{Name: name, Properties: props})
		cur = make(map[string]string)
	}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		cur[k] = v
	}
	flush()
	slices.SortFunc(out, func(a, b SystemdUnitActual) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// tokenizeSystemdEnv splits a systemd Environment= property value into tokens,
// honoring single/double quotes and backslash escapes inside double quotes.
func tokenizeSystemdEnv(raw string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			inToken = true
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			} else {
				cur.WriteByte(ch)
			}
			inToken = true
			continue
		}
		switch ch {
		case ' ', '\t', '\r', '\n':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			escaped = true
			inToken = true
		default:
			cur.WriteByte(ch)
			inToken = true
		}
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// ParseSystemdEnvironment parses space-separated KEY=VALUE tokens from systemd Environment=.
func ParseSystemdEnvironment(raw string) map[string]string {
	tokens := tokenizeSystemdEnv(strings.TrimSpace(raw))
	if len(tokens) == 0 {
		return nil
	}
	out := make(map[string]string, len(tokens))
	for _, tok := range tokens {
		k, v, ok := strings.Cut(tok, "=")
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// RedactSystemdEnvironment redacts sensitive keys and inline secrets inside a systemd Environment= string.
func RedactSystemdEnvironment(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	tokens := tokenizeSystemdEnv(trimmed)
	if len(tokens) == 0 {
		return ""
	}
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			out = append(out, Redact(tok))
			continue
		}
		key := strings.TrimSpace(k)
		var safeVal string
		if IsSensitiveKey(key) {
			safeVal = "<REDACTED>"
		} else {
			safeVal = Redact(v)
		}
		if strings.ContainsAny(safeVal, " \t\n\r\"'\\") {
			out = append(out, fmt.Sprintf("%s=%q", key, safeVal))
		} else {
			out = append(out, key+"="+safeVal)
		}
	}
	return strings.Join(out, " ")
}

func extractTimerBlocks(raw string) []string {
	var blocks []string
	depth := 0
	start := -1
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '{':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					blocks = append(blocks, strings.TrimSpace(raw[start:i]))
					start = -1
				}
			}
		}
	}
	if len(blocks) == 0 {
		if t := strings.TrimSpace(raw); t != "" {
			blocks = append(blocks, t)
		}
	}
	return blocks
}

// ParseSystemdTimersCalendar extracts OnCalendar values from `systemctl show -p TimersCalendar`.
func ParseSystemdTimersCalendar(raw string) []string {
	var out []string
	for _, block := range extractTimerBlocks(raw) {
		for _, part := range strings.Split(block, ";") {
			seg := strings.TrimSpace(part)
			if val, ok := strings.CutPrefix(seg, "OnCalendar="); ok {
				if v := strings.TrimSpace(val); v != "" {
					out = append(out, v)
				}
			}
		}
	}
	return out
}

// ParseSystemdTimersMonotonic extracts key=value entries from `systemctl show -p TimersMonotonic`.
func ParseSystemdTimersMonotonic(raw string) map[string]string {
	out := make(map[string]string)
	for _, block := range extractTimerBlocks(raw) {
		for _, part := range strings.Split(block, ";") {
			seg := strings.TrimSpace(part)
			k, v, ok := strings.Cut(seg, "=")
			if !ok {
				continue
			}
			key := strings.TrimSpace(k)
			if key == "" || key == "next_elapse" {
				continue
			}
			if val := strings.TrimSpace(v); val != "" {
				out[key] = val
			}
		}
	}
	return out
}

// CompareSystemd compares expected slices/units against a live systemd snapshot.
func CompareSystemd(target *SystemdTarget, actual *SystemdSnapshot) DomainResult {
	res := DomainResult{Domain: DomainSystemd, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "systemd", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	for _, failed := range actual.FailedUnits {
		name := strings.TrimSpace(failed)
		if name != "" {
			addDiff(&res, "failed_units", name, "ActiveState", "failed", "active", "failed")
		}
	}

	actMap := make(map[string]map[string]string, len(actual.Units))
	for _, u := range actual.Units {
		actMap[u.Name] = u.Properties
	}

	for _, s := range target.Slices {
		props, ok := actMap[s.Name]
		if !ok {
			addDiff(&res, "slices", s.Name, "LoadState", "missing", "loaded", "<missing>")
			continue
		}
		if props["LoadState"] == "not-found" || props["LoadState"] == "masked" {
			addDiff(&res, "slices", s.Name, "LoadState", "drifted", "loaded", props["LoadState"])
			continue
		}
		compareIntProp(&res, "slices", s.Name, "CPUWeight", s.CPUWeight, props)
		compareIntProp(&res, "slices", s.Name, "IOWeight", s.IOWeight, props)
		compareMemProp(&res, "slices", s.Name, "MemoryLow", s.MemoryLow, props)
		compareMemProp(&res, "slices", s.Name, "MemoryHigh", s.MemoryHigh, props)
		compareMemProp(&res, "slices", s.Name, "MemoryMax", s.MemoryMax, props)
		compareMemProp(&res, "slices", s.Name, "MemorySwapMax", s.MemorySwapMax, props)
		compareBoolPtrProp(&res, "slices", s.Name, "CPUAccounting", s.CPUAccounting, props)
		compareBoolPtrProp(&res, "slices", s.Name, "IOAccounting", s.IOAccounting, props)
		compareBoolPtrProp(&res, "slices", s.Name, "MemoryAccounting", s.MemoryAccounting, props)
	}

	for _, u := range target.Units {
		props, ok := actMap[u.Name]
		if !ok {
			addDiff(&res, "units", u.Name, "LoadState", "missing", "loaded", "<missing>")
			continue
		}
		if u.LoadState != "" && u.LoadState != "loaded" {
			compareExactProp(&res, "units", u.Name, "LoadState", u.LoadState, props)
			continue
		}
		if props["LoadState"] == "not-found" || props["LoadState"] == "masked" {
			addDiff(&res, "units", u.Name, "LoadState", "drifted", "loaded", props["LoadState"])
			continue
		}
		compareExactProp(&res, "units", u.Name, "LoadState", u.LoadState, props)
		compareExactProp(&res, "units", u.Name, "UnitFileState", u.UnitFileState, props)
		compareExactProp(&res, "units", u.Name, "OnFailure", u.OnFailure, props)
		if u.Slice != "" && (u.ManageSlice == nil || *u.ManageSlice) {
			compareExactProp(&res, "units", u.Name, "Slice", u.Slice, props)
		}
		compareIntProp(&res, "units", u.Name, "CPUWeight", u.CPUWeight, props)
		compareIntProp(&res, "units", u.Name, "IOWeight", u.IOWeight, props)
		compareMemProp(&res, "units", u.Name, "MemoryHigh", u.MemoryHigh, props)
		compareMemProp(&res, "units", u.Name, "MemoryMax", u.MemoryMax, props)
		compareMemProp(&res, "units", u.Name, "MemorySwapMax", u.MemorySwapMax, props)
		compareIntProp(&res, "units", u.Name, "TasksMax", u.TasksMax, props)
		if u.TimeoutStopSec != "" {
			compareDurationProp(&res, "units", u.Name, "TimeoutStopUSec", u.TimeoutStopSec, props)
		}
		compareIntPtrProp(&res, "units", u.Name, "Nice", u.Nice, props)
		compareExactProp(&res, "units", u.Name, "StateDirectory", u.StateDirectory, props)
		if len(u.Environment) > 0 {
			actEnv := ParseSystemdEnvironment(props["Environment"])
			for _, k := range slices.Sorted(maps.Keys(u.Environment)) {
				expVal := u.Environment[k]
				actVal, exists := actEnv[k]
				if !exists {
					addDiff(&res, "units", u.Name, "Environment."+k, "missing", expVal, "<missing>")
				} else if actVal != expVal {
					addDiff(&res, "units", u.Name, "Environment."+k, "drifted", expVal, actVal)
				} else {
					res.Matched++
				}
			}
		}
		if u.OnCalendar != "" {
			cals := ParseSystemdTimersCalendar(props["TimersCalendar"])
			expCal := strings.TrimSpace(u.OnCalendar)
			if len(cals) == 0 {
				addDiff(&res, "units", u.Name, "OnCalendar", "missing", expCal, "<missing>")
			} else if slices.Contains(cals, expCal) {
				res.Matched++
			} else {
				addDiff(&res, "units", u.Name, "OnCalendar", "drifted", expCal, strings.Join(cals, "; "))
			}
		}
		compareBoolPtrProp(&res, "units", u.Name, "Persistent", u.Persistent, props)
		if u.RandomizedDelaySec != "" {
			compareDurationProp(&res, "units", u.Name, "RandomizedDelayUSec", u.RandomizedDelaySec, props)
		}
		if u.OnBootSec != "" || u.OnUnitActiveSec != "" {
			mono := ParseSystemdTimersMonotonic(props["TimersMonotonic"])
			if u.OnBootSec != "" {
				actVal := mono["OnBootSec"]
				if actVal == "" {
					actVal = mono["OnBootUSec"]
				}
				compareDurationValue(&res, "units", u.Name, "OnBootSec", u.OnBootSec, actVal)
			}
			if u.OnUnitActiveSec != "" {
				actVal := mono["OnUnitActiveSec"]
				if actVal == "" {
					actVal = mono["OnUnitActiveUSec"]
				}
				compareDurationValue(&res, "units", u.Name, "OnUnitActiveSec", u.OnUnitActiveSec, actVal)
			}
		}
		if u.Restart != "" && (u.ManageRestart == nil || *u.ManageRestart) {
			compareExactProp(&res, "units", u.Name, "Restart", u.Restart, props)
		}
		compareExactProp(&res, "units", u.Name, "ActiveState", u.ActiveState, props)
		compareExactProp(&res, "units", u.Name, "SubState", u.SubState, props)

		if u.ManageNoNewPrivileges == nil || *u.ManageNoNewPrivileges {
			compareBoolPtrProp(&res, "units", u.Name, "NoNewPrivileges", u.NoNewPrivileges, props)
		}
		compareBoolPtrProp(&res, "units", u.Name, "PrivateDevices", u.PrivateDevices, props)
		compareBoolPtrProp(&res, "units", u.Name, "ProtectKernelTunables", u.ProtectKernelTunables, props)
		compareBoolPtrProp(&res, "units", u.Name, "ProtectKernelModules", u.ProtectKernelModules, props)
		compareBoolPtrProp(&res, "units", u.Name, "ProtectKernelLogs", u.ProtectKernelLogs, props)
		compareBoolPtrProp(&res, "units", u.Name, "ProtectClock", u.ProtectClock, props)
		compareBoolPtrProp(&res, "units", u.Name, "ProtectHostname", u.ProtectHostname, props)
		compareBoolPtrProp(&res, "units", u.Name, "RestrictRealtime", u.RestrictRealtime, props)
		compareBoolPtrProp(&res, "units", u.Name, "LockPersonality", u.LockPersonality, props)
		compareExactProp(&res, "units", u.Name, "SystemCallArchitectures", u.SystemCallArchitectures, props)
		compareExactProp(&res, "units", u.Name, "RestrictAddressFamilies", u.RestrictAddressFamilies, props)

		if u.SecurityProfile != "" && u.SecurityProfile != "none" {
			profileProps := SecurityProfileExpected[u.SecurityProfile]
			for _, k := range slices.Sorted(maps.Keys(profileProps)) {
				compareExactProp(&res, "units", u.Name, k, profileProps[k], props)
			}
		}
	}

	res.ComputeStatus()
	return res
}

func compareExactProp(res *DomainResult, section, unit, prop, expected string, props map[string]string) {
	if expected == "" {
		return
	}
	actual := strings.TrimSpace(props[prop])
	if actual == "" {
		addDiff(res, section, unit, prop, "missing", expected, "<missing>")
		return
	}
	if actual != expected {
		addDiff(res, section, unit, prop, "drifted", expected, actual)
		return
	}
	res.Matched++
}

func compareIntProp(res *DomainResult, section, unit, prop string, expected int, props map[string]string) {
	if expected == 0 {
		return
	}
	actual := strings.TrimSpace(props[prop])
	expStr := strconv.Itoa(expected)
	if actual == "" {
		addDiff(res, section, unit, prop, "missing", expStr, "<missing>")
		return
	}
	if actual != expStr {
		addDiff(res, section, unit, prop, "drifted", expStr, actual)
		return
	}
	res.Matched++
}

func compareBoolPtrProp(res *DomainResult, section, unit, prop string, expected *bool, props map[string]string) {
	if expected == nil {
		return
	}
	expStr := boolStr(*expected)
	raw := strings.TrimSpace(props[prop])
	if raw == "" {
		addDiff(res, section, unit, prop, "missing", expStr, "<missing>")
		return
	}
	norm, ok := normalizeBool(raw)
	if !ok || norm != expStr {
		addDiff(res, section, unit, prop, "drifted", expStr, raw)
		return
	}
	res.Matched++
}

func compareMemProp(res *DomainResult, section, unit, prop, expected string, props map[string]string) {
	if strings.TrimSpace(expected) == "" {
		return
	}
	actual := strings.TrimSpace(props[prop])
	if actual == "" {
		addDiff(res, section, unit, prop, "missing", expected, "<missing>")
		return
	}
	expB, expInf, err := ParseIECBytes(expected)
	if err != nil {
		addDiff(res, section, unit, prop, "policy_violation", expected, err.Error())
		return
	}
	actB, actInf, err := ParseIECBytes(actual)
	if err != nil {
		addDiff(res, section, unit, prop, "drifted", expected, actual)
		return
	}
	if expInf != actInf || expB != actB {
		addDiff(res, section, unit, prop, "drifted", expected, actual)
		return
	}
	res.Matched++
}

func compareIntPtrProp(res *DomainResult, section, unit, prop string, expected *int, props map[string]string) {
	if expected == nil {
		return
	}
	actual := strings.TrimSpace(props[prop])
	expStr := strconv.Itoa(*expected)
	if actual == "" {
		addDiff(res, section, unit, prop, "missing", expStr, "<missing>")
		return
	}
	if actual != expStr {
		addDiff(res, section, unit, prop, "drifted", expStr, actual)
		return
	}
	res.Matched++
}

func compareDurationProp(res *DomainResult, section, unit, prop, expected string, props map[string]string) {
	compareDurationValue(res, section, unit, prop, expected, props[prop])
}

func compareDurationValue(res *DomainResult, section, unit, prop, expected, rawActual string) {
	expTrim := strings.TrimSpace(expected)
	actual := strings.TrimSpace(rawActual)
	if actual == "" {
		addDiff(res, section, unit, prop, "missing", expTrim, "<missing>")
		return
	}
	if actual == expTrim {
		res.Matched++
		return
	}
	expUS, err := ParseSystemdDurationUS(expTrim)
	if err != nil {
		addDiff(res, section, unit, prop, "policy_violation", expTrim, err.Error())
		return
	}
	actUS, err := ParseSystemdDurationUS(actual)
	if err != nil {
		addDiff(res, section, unit, prop, "drifted", expTrim, actual)
		return
	}
	if expUS != actUS {
		addDiff(res, section, unit, prop, "drifted", expTrim, actual)
		return
	}
	res.Matched++
}
