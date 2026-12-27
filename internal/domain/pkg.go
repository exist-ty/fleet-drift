package domain

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// PGDGMaxWildcardPriority caps non-allowlisted or wildcard PGDG APT pins.
	PGDGMaxWildcardPriority = 100
)

var (
	aptNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	pkgNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)

	pgdgAllowedElevated = map[string]bool{
		"pgbouncer":            true,
		"postgresql-18":        true,
		"postgresql-client-18": true,
		"pgbackrest":           true,
	}
	pgdgPinMarkerRe = regexp.MustCompile(`(?i)(?:apt\.postgresql\.org|postgresql\.org|[a-z0-9-]+-pgdg|o\s*=\s*postgresql)`)
	pinVersionRe    = regexp.MustCompile(`(?i)^version\s+(.+)$`)
	pgVersion19Re   = regexp.MustCompile(`(?i)(?:^|[\s/:^])(?:[0-9]+:)?19(?:[/.*~+\-\\$]|$)`)
)

// AptRepo declares a Debian DEB822 .sources repository file.
type AptRepo struct {
	Name          string `json:"name"`
	Types         string `json:"types"`
	URIs          string `json:"uris"`
	Suites        string `json:"suites"`
	Components    string `json:"components"`
	Architectures string `json:"architectures,omitempty"`
	SignedBy      string `json:"signed_by"`
}

// PinStanza describes one stanza in /etc/apt/preferences.d/*.pref.
type PinStanza struct {
	Package     string `json:"package"`
	Pin         string `json:"pin"`
	PinPriority int    `json:"pin_priority"`
}

// AptPin declares an APT preferences file.
type AptPin struct {
	Name    string      `json:"name"`
	Stanzas []PinStanza `json:"stanzas"`
}

// DeclaredPackage declares a package and exact expected version.
type DeclaredPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  string `json:"source,omitempty"`
	Notes   string `json:"notes,omitempty"`
}

// KernelWaiverTarget tracks a temporary waiver allowing an older running kernel version.
type KernelWaiverTarget struct {
	CurrentRunning string `json:"current_running,omitempty"`
	TargetVersion  string `json:"target_version"`
	Expires        string `json:"expires"`
}

// PkgTarget is the declarative APT/package baseline.
type PkgTarget struct {
	Repos                     []AptRepo           `json:"repos"`
	Pins                      []AptPin            `json:"pins"`
	Packages                  []DeclaredPackage   `json:"packages"`
	ManualPackages            []string            `json:"manual_packages,omitempty"`
	KernelWaiver              *KernelWaiverTarget `json:"kernel_waiver,omitempty"`
	MaxPendingSecurityUpdates *int                `json:"max_pending_security_updates,omitempty"`
}

// PkgActualPackage holds one installed package from dpkg-query.
type PkgActualPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"`
}

// PkgSnapshot is the read-only snapshot for pkg.
type PkgSnapshot struct {
	Packages           []PkgActualPackage `json:"packages"`
	Sources            map[string]string  `json:"sources"`
	Pins               map[string]string  `json:"pins"`
	SecurityUpgradable []string           `json:"security_upgradable,omitempty"`
	ManualPackages     []string           `json:"manual_packages,omitempty"`
	RunningKernel      string             `json:"running_kernel,omitempty"`
}

// ValidatePkg validates declared repos, pins, and packages including strict PGDG policy.
func ValidatePkg(target *PkgTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainPkg, Target: t, Message: msg})
	}

	seenRepos := make(map[string]bool, len(target.Repos))
	for _, r := range target.Repos {
		if !aptNameRe.MatchString(r.Name) {
			add(r.Name, "invalid APT repo name")
		}
		if seenRepos[r.Name] {
			add(r.Name, "duplicate APT repo name")
		}
		seenRepos[r.Name] = true
		if strings.TrimSpace(r.Types) == "" || strings.TrimSpace(r.URIs) == "" ||
			strings.TrimSpace(r.Suites) == "" || strings.TrimSpace(r.Components) == "" ||
			strings.TrimSpace(r.SignedBy) == "" {
			add(r.Name, "types, uris, suites, components, and signed_by must be non-empty")
		}
	}

	seenPins := make(map[string]bool, len(target.Pins))
	for _, p := range target.Pins {
		if !aptNameRe.MatchString(p.Name) {
			add(p.Name, "invalid APT pin name")
		}
		if seenPins[p.Name] {
			add(p.Name, "duplicate APT pin name")
		}
		seenPins[p.Name] = true
		if len(p.Stanzas) == 0 {
			add(p.Name, "pin stanzas must be non-empty")
		}
	}
	for _, msg := range ValidateAptPinPolicy(target.Pins) {
		add("apt_pins", msg)
	}

	seenPkgs := make(map[string]bool, len(target.Packages))
	for _, pkg := range target.Packages {
		if !pkgNameRe.MatchString(pkg.Name) {
			add(pkg.Name, "invalid Debian package name")
		}
		if seenPkgs[pkg.Name] {
			add(pkg.Name, "duplicate declared package")
		}
		seenPkgs[pkg.Name] = true
		if strings.TrimSpace(pkg.Version) == "" {
			add(pkg.Name, "version must be non-empty")
		}
	}

	seenManual := make(map[string]bool, len(target.ManualPackages))
	for _, name := range target.ManualPackages {
		n := strings.TrimSpace(name)
		if !pkgNameRe.MatchString(n) {
			add(n, "invalid manual package name")
		}
		if seenManual[n] {
			add(n, "duplicate manual package")
		}
		seenManual[n] = true
	}

	if kw := target.KernelWaiver; kw != nil {
		if strings.TrimSpace(kw.TargetVersion) == "" {
			add("kernel_waiver", "target_version must be non-empty")
		}
		if _, err := parseISODateUTC(kw.Expires); err != nil {
			add("kernel_waiver", fmt.Sprintf("invalid expires %q: %v", kw.Expires, err))
		}
	}

	if target.MaxPendingSecurityUpdates != nil && *target.MaxPendingSecurityUpdates < 0 {
		add("max_pending_security_updates", fmt.Sprintf("must be >= 0, got %d", *target.MaxPendingSecurityUpdates))
	}

	return issues
}

// ValidateAptPinPolicy enforces strict PGDG and version-pin safety invariants.
// Rules:
//   - Empty/whitespace package list is always rejected.
//   - `Pin: version ...` with wildcard `*` package is always rejected.
//   - `Pin: version 19.*` (or `19...`) with Pin-Priority > 100 for libpq5 or postgresql* is rejected.
//   - PGDG pins (apt.postgresql.org / trixie-pgdg / o=postgresql / postgresql.org) may only raise
//     explicitly allowlisted packages (pgbouncer, postgresql-18, postgresql-client-18, pgbackrest)
//     above PGDGMaxWildcardPriority (100). Wildcards, postgresql-17, postgresql-client-17, libpq5,
//     and other non-allowlisted packages > 100 are rejected.
func ValidateAptPinPolicy(pins []AptPin) []string {
	var errs []string
	for _, pin := range pins {
		for sIdx, stanza := range pin.Stanzas {
			label := fmt.Sprintf("pin %q stanza[%d]", pin.Name, sIdx)
			pkgs := strings.Fields(strings.ToLower(stanza.Package))
			if len(pkgs) == 0 {
				errs = append(errs, fmt.Sprintf("%s: empty package list", label))
				continue
			}
			pinLower := strings.ToLower(strings.TrimSpace(stanza.Pin))
			if pinLower == "" {
				errs = append(errs, fmt.Sprintf("%s: empty pin expression", label))
				continue
			}

			// Blanket or wildcard version pins break APT dependency resolution.
			if vm := pinVersionRe.FindStringSubmatch(pinLower); vm != nil {
				verSpec := strings.TrimSpace(vm[1])
				for _, pkg := range pkgs {
					pkgBase, _, _ := strings.Cut(pkg, ":")
					if strings.Contains(pkgBase, "*") {
						errs = append(errs, fmt.Sprintf("%s: Pin: version %q with wildcard package %q is forbidden", label, verSpec, pkg))
					}
					if stanza.PinPriority > PGDGMaxWildcardPriority &&
						pgVersion19Re.MatchString(verSpec) &&
						(pkgBase == "libpq5" || strings.HasPrefix(pkgBase, "postgresql")) {
						errs = append(errs, fmt.Sprintf("%s: raises %q to Pin: version %q with priority %d (max %d)",
							label, pkg, verSpec, stanza.PinPriority, PGDGMaxWildcardPriority))
					}
				}
			}

			if !pgdgPinMarkerRe.MatchString(pinLower) || stanza.PinPriority <= PGDGMaxWildcardPriority {
				continue
			}

			var disallowed []string
			for _, pkg := range pkgs {
				pkgBase, _, _ := strings.Cut(pkg, ":")
				if strings.Contains(pkgBase, "*") || !pgdgAllowedElevated[pkgBase] {
					disallowed = append(disallowed, pkg)
				}
			}
			if len(disallowed) > 0 {
				errs = append(errs, fmt.Sprintf(
					"%s: raises %q (%s) from PGDG to priority %d (max %d)",
					label, stanza.Package, strings.Join(disallowed, ","), stanza.PinPriority, PGDGMaxWildcardPriority,
				))
			}
		}
	}
	return errs
}

// ParseAndValidatePrefFile parses raw Debian apt_preferences(5) text and runs strict policy checks.
// It rejects duplicate keys inside a single stanza, empty package lists, malformed lines,
// non-integer Pin-Priority, and any violation reported by ValidateAptPinPolicy.
func ParseAndValidatePrefFile(text, sourceName string) ([]PinStanza, []string) {
	var stanzas []PinStanza
	var errs []string
	current := make(map[string]string)

	flush := func(endLine int) {
		if len(current) == 0 {
			return
		}
		var missing []string
		for _, k := range []string{"package", "pin", "pin-priority"} {
			if strings.TrimSpace(current[k]) == "" {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			errs = append(errs, fmt.Sprintf("%s:%d: incomplete APT preferences stanza missing %s",
				sourceName, endLine, strings.Join(missing, ", ")))
			clear(current)
			return
		}
		prio, err := strconv.Atoi(current["pin-priority"])
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s:%d: non-integer Pin-Priority %q",
				sourceName, endLine, current["pin-priority"]))
			clear(current)
			return
		}
		stanzas = append(stanzas, PinStanza{
			Package:     current["package"],
			Pin:         current["pin"],
			PinPriority: prio,
		})
		clear(current)
	}

	lines := strings.Split(text, "\n")
	for i, rawLine := range lines {
		lineno := i + 1
		stripped := strings.TrimSpace(rawLine)
		if stripped == "" {
			flush(lineno)
			continue
		}
		if strings.HasPrefix(stripped, "#") {
			continue
		}
		key, val, ok := strings.Cut(stripped, ":")
		if !ok {
			errs = append(errs, fmt.Sprintf("%s:%d: malformed preferences line %q", sourceName, lineno, stripped))
			continue
		}
		keyNorm := strings.ToLower(strings.TrimSpace(key))
		valNorm := strings.TrimSpace(val)
		if keyNorm == "" {
			errs = append(errs, fmt.Sprintf("%s:%d: empty preferences key", sourceName, lineno))
			continue
		}
		if _, dup := current[keyNorm]; dup {
			errs = append(errs, fmt.Sprintf("%s:%d: duplicate key %q inside APT preferences stanza",
				sourceName, lineno, keyNorm))
			continue
		}
		if keyNorm == "pin-priority" {
			if _, err := strconv.Atoi(valNorm); err != nil {
				errs = append(errs, fmt.Sprintf("%s:%d: non-integer Pin-Priority %q", sourceName, lineno, valNorm))
				continue
			}
		}
		if keyNorm == "package" && len(strings.Fields(valNorm)) == 0 {
			errs = append(errs, fmt.Sprintf("%s:%d: empty package list in APT preferences stanza", sourceName, lineno))
			continue
		}
		current[keyNorm] = valNorm
	}
	flush(len(lines))

	if len(stanzas) == 0 && len(errs) == 0 {
		errs = append(errs, fmt.Sprintf("%s: empty APT preferences file", sourceName))
	}
	if len(errs) > 0 {
		return stanzas, errs
	}
	policyErrs := ValidateAptPinPolicy([]AptPin{{Name: sourceName, Stanzas: stanzas}})
	return stanzas, policyErrs
}

// ParseDpkgQuery parses `dpkg-query -W -f='${Package}\t${Version}\t${Status}\n'` stdout.
func ParseDpkgQuery(text string) []PkgActualPackage {
	var out []PkgActualPackage
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 3 {
			continue
		}
		out = append(out, PkgActualPackage{
			Name:    strings.TrimSpace(parts[0]),
			Version: strings.TrimSpace(parts[1]),
			Status:  strings.TrimSpace(parts[2]),
		})
	}
	slices.SortFunc(out, func(a, b PkgActualPackage) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out
}

// RenderAptRepoSource renders a canonical DEB822 .sources representation for comparison.
func RenderAptRepoSource(r AptRepo) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Types: %s\n", r.Types)
	fmt.Fprintf(&b, "URIs: %s\n", r.URIs)
	fmt.Fprintf(&b, "Suites: %s\n", r.Suites)
	fmt.Fprintf(&b, "Components: %s\n", r.Components)
	if r.Architectures != "" {
		fmt.Fprintf(&b, "Architectures: %s\n", r.Architectures)
	}
	fmt.Fprintf(&b, "Signed-By: %s\n", r.SignedBy)
	return strings.TrimSpace(b.String())
}

// RenderAptPinPref renders a canonical apt_preferences(5) file representation for comparison.
func RenderAptPinPref(p AptPin) string {
	blocks := make([]string, 0, len(p.Stanzas))
	for _, s := range p.Stanzas {
		blocks = append(blocks, fmt.Sprintf("Package: %s\nPin: %s\nPin-Priority: %d", s.Package, s.Pin, s.PinPriority))
	}
	return strings.Join(blocks, "\n\n")
}

func normalizeDEB822Fields(text string) (map[string]string, error) {
	out := make(map[string]string)
	for i, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: duplicate DEB822 key %q", i+1, key)
		}
		out[key] = strings.TrimSpace(v)
	}
	return out, nil
}

// ComparePkg compares declared repos, pins, packages, manual packages, kernel waivers, and security updates at the current UTC time.
func ComparePkg(target *PkgTarget, actual *PkgSnapshot) DomainResult {
	return ComparePkgAt(target, actual, time.Now().UTC())
}

// ComparePkgAt compares declared repos, pins, packages, manual packages, kernel waivers, and security updates at now.
func ComparePkgAt(target *PkgTarget, actual *PkgSnapshot, now time.Time) DomainResult {
	res := DomainResult{Domain: DomainPkg, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "pkg", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	actPkgs := make(map[string]PkgActualPackage, len(actual.Packages))
	for _, p := range actual.Packages {
		actPkgs[p.Name] = p
	}
	for _, exp := range target.Packages {
		act, ok := actPkgs[exp.Name]
		if !ok || !strings.Contains(act.Status, "installed") {
			addDiff(&res, "packages", exp.Name, "version", "missing", exp.Version, "<missing>")
			continue
		}
		if exp.Version != act.Version {
			addDiff(&res, "packages", exp.Name, "version", "drifted", exp.Version, act.Version)
			continue
		}
		res.Matched++
	}

	for _, exp := range target.Repos {
		filename := exp.Name + ".sources"
		raw, ok := actual.Sources[filename]
		if !ok {
			raw, ok = actual.Sources[exp.Name]
		}
		if !ok {
			addDiff(&res, "apt_repos", filename, "present", "missing", exp.URIs, "<missing>")
			continue
		}
		expFields, expErr := normalizeDEB822Fields(RenderAptRepoSource(exp))
		actFields, actErr := normalizeDEB822Fields(raw)
		if expErr != nil || actErr != nil {
			errMsg := ""
			if actErr != nil {
				errMsg = actErr.Error()
			} else {
				errMsg = expErr.Error()
			}
			addDiff(&res, "apt_repos", filename, "content", "policy_violation", "unique DEB822 keys", errMsg)
			continue
		}
		if !maps.Equal(expFields, actFields) {
			addDiff(&res, "apt_repos", filename, "content", "drifted", RenderAptRepoSource(exp), strings.TrimSpace(raw))
			continue
		}
		res.Matched++
	}

	for _, exp := range target.Pins {
		filename := exp.Name + ".pref"
		raw, ok := actual.Pins[filename]
		if !ok {
			raw, ok = actual.Pins[exp.Name]
		}
		if !ok {
			addDiff(&res, "apt_pins", filename, "present", "missing", RenderAptPinPref(exp), "<missing>")
			continue
		}
		actStanzas, policyErrs := ParseAndValidatePrefFile(raw, filename)
		if len(policyErrs) > 0 {
			for _, pe := range policyErrs {
				addDiff(&res, "apt_pins", filename, "policy", "policy_violation", "valid PGDG policy", pe)
			}
			continue
		}
		if !slices.Equal(exp.Stanzas, actStanzas) {
			addDiff(&res, "apt_pins", filename, "stanzas", "drifted", RenderAptPinPref(exp), strings.TrimSpace(raw))
			continue
		}
		res.Matched++
	}

	// Validate any extra .pref files present on the host against strict PGDG pin policy.
	knownPins := make(map[string]bool, len(target.Pins)*2)
	for _, p := range target.Pins {
		knownPins[p.Name+".pref"] = true
		knownPins[p.Name] = true
	}
	for _, name := range slices.Sorted(maps.Keys(actual.Pins)) {
		if knownPins[name] {
			continue
		}
		_, policyErrs := ParseAndValidatePrefFile(actual.Pins[name], name)
		for _, pe := range policyErrs {
			addDiff(&res, "apt_pins", name, "policy", "policy_violation", "valid PGDG policy", pe)
		}
	}

	if len(target.ManualPackages) > 0 {
		expSet := make(map[string]bool, len(target.ManualPackages))
		for _, p := range target.ManualPackages {
			if s := strings.TrimSpace(p); s != "" {
				expSet[s] = true
			}
		}
		actSet := make(map[string]bool, len(actual.ManualPackages))
		for _, p := range actual.ManualPackages {
			if s := strings.TrimSpace(p); s != "" {
				actSet[s] = true
			}
		}
		for _, name := range slices.Sorted(maps.Keys(expSet)) {
			if !actSet[name] {
				addDiff(&res, "manual_packages", name, "installed_manual", "missing", "manual", "<missing>")
			} else {
				res.Matched++
			}
		}
		for _, name := range slices.Sorted(maps.Keys(actSet)) {
			if !expSet[name] {
				addDiff(&res, "manual_packages", name, "installed_manual", "drifted", "<absent>", "manual")
			}
		}
	}

	if kw := target.KernelWaiver; kw != nil {
		running := strings.TrimSpace(actual.RunningKernel)
		targetVer := strings.TrimSpace(kw.TargetVersion)
		if running != "" && running == targetVer {
			res.Matched++
		} else {
			expDate, err := parseISODateUTC(kw.Expires)
			if err != nil {
				addDiff(&res, "kernel_waiver", "running_kernel", "expires", "policy_violation", "YYYY-MM-DD", kw.Expires)
			} else {
				today := now.UTC().Truncate(24 * time.Hour)
				if today.After(expDate) {
					actLabel := running
					if actLabel == "" {
						actLabel = "<missing>"
					}
					addDiff(&res, "kernel_waiver", "running_kernel", "expired_waiver", "policy_violation", targetVer, fmt.Sprintf("%s (expired %s)", actLabel, strings.TrimSpace(kw.Expires)))
				} else {
					res.Matched++
				}
			}
		}
	}

	if target.MaxPendingSecurityUpdates != nil {
		count := 0
		for _, secPkg := range actual.SecurityUpgradable {
			if strings.TrimSpace(secPkg) != "" {
				count++
			}
		}
		if count > *target.MaxPendingSecurityUpdates {
			addDiff(&res, "security_upgradable", "budget", "pending_count", "policy_violation",
				fmt.Sprintf("<=%d", *target.MaxPendingSecurityUpdates), strconv.Itoa(count))
		} else {
			res.Matched++
		}
	} else {
		for _, secPkg := range actual.SecurityUpgradable {
			if s := strings.TrimSpace(secPkg); s != "" {
				addDiff(&res, "security_upgradable", s, "upgrade", "drifted", "up-to-date", s)
			}
		}
	}

	res.ComputeStatus()
	return res
}
