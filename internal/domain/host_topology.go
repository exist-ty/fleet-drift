package domain

import (
	"fmt"
	"maps"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	ScopeLoopback = "loopback"
	ScopeLAN      = "lan"
	ScopePublic   = "public"
	ScopeWildcard = "wildcard"

	VolumeLifecycleActive           = "active"
	VolumeLifecycleRollbackRetained = "rollback_retained"
	VolumeLifecycleUnmountedReview  = "unmounted_review"

	bytesPerGiB int64 = 1024 * 1024 * 1024
)

var (
	ssProcNameRe      = regexp.MustCompile(`\("([^"]+)",pid=\d+,fd=\d+\)`)
	nftTableRe        = regexp.MustCompile(`^(?:inet|ip|ip6|arp|bridge|netdev) [A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	nftChainRe        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	nftPriorityRe     = regexp.MustCompile(`^[A-Za-z0-9_+-]+$`)
	nftBaseChainRe    = regexp.MustCompile(`^type\s+([a-z]+)\s+hook\s+([a-z]+)\s+priority\s+([A-Za-z0-9_+-]+)\s*;\s*policy\s+(accept|drop)\s*;?$`)
	nftValidChainType = map[string]bool{"filter": true, "nat": true, "route": true}
	nftValidHooks     = map[string]bool{"input": true, "forward": true, "output": true, "prerouting": true, "postrouting": true, "ingress": true, "egress": true}
)

// IsValidNftablesTable reports whether table matches "<family> <name>".
func IsValidNftablesTable(table string) bool {
	return nftTableRe.MatchString(table)
}

// IsValidNftablesChain reports whether chain is a safe nftables chain identifier.
func IsValidNftablesChain(chain string) bool {
	return nftChainRe.MatchString(chain)
}

// Listener describes a TCP listening socket.
type Listener struct {
	Scope   string `json:"scope"`
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	Process string `json:"process"`
	Note    string `json:"note,omitempty"`
}

// FstabMount describes an active non-noauto /etc/fstab entry.
type FstabMount struct {
	Target  string `json:"target"`
	Source  string `json:"source"`
	FSType  string `json:"fstype"`
	Options string `json:"options"`
}

// LiveMount describes a live block-backed mount from findmnt.
type LiveMount struct {
	Target          string   `json:"target"`
	Source          string   `json:"source"`
	FSType          string   `json:"fstype"`
	RequiredOptions []string `json:"required_options"`
}

// SwapDevice describes an expected active swap device.
type SwapDevice struct {
	Name           string  `json:"name"`
	Type           string  `json:"type"`
	MinSizeGB      int     `json:"min_size_gb,omitempty"`
	MinSizeGiB     float64 `json:"min_size_gib,omitempty"`
	NominalSizeGiB float64 `json:"nominal_size_gib,omitempty"`
	MinSizeBytes   int64   `json:"min_size_bytes,omitempty"`
	Note           string  `json:"note,omitempty"`
}

func (s SwapDevice) effectiveMinSizeBytes() int64 {
	if s.MinSizeBytes > 0 {
		return s.MinSizeBytes
	}
	if s.MinSizeGiB > 0 && !math.IsNaN(s.MinSizeGiB) && !math.IsInf(s.MinSizeGiB, 0) {
		maxGiB := float64(math.MaxInt64 / bytesPerGiB)
		if s.MinSizeGiB <= maxGiB {
			return int64(s.MinSizeGiB * float64(bytesPerGiB))
		}
	}
	if s.MinSizeGB > 0 {
		return int64(s.MinSizeGB) * bytesPerGiB
	}
	return 0
}

// DockerVolume describes a Docker volume.
type DockerVolume struct {
	Name           string `json:"name"`
	Driver         string `json:"driver"`
	Lifecycle      string `json:"lifecycle,omitempty"`
	OwnerContainer string `json:"owner_container,omitempty"`
	MountDest      string `json:"mount_dest,omitempty"`
	Anonymous      *bool  `json:"anonymous,omitempty"`
	RetainUntil    string `json:"retain_until,omitempty"`
	Note           string `json:"note,omitempty"`
}

// NftablesTarget describes the expected nftables base chain and ordered rules.
type NftablesTarget struct {
	Table     string   `json:"table"`
	Chain     string   `json:"chain"`
	ChainType string   `json:"chain_type"`
	Hook      string   `json:"hook"`
	Priority  string   `json:"priority"`
	Policy    string   `json:"policy"`
	Rules     []string `json:"rules"`
}

// NftablesActual holds the parsed nftables base chain and rules from `nft list table`.
type NftablesActual struct {
	Table     string   `json:"table"`
	Chain     string   `json:"chain"`
	ChainType string   `json:"chain_type"`
	Hook      string   `json:"hook"`
	Priority  string   `json:"priority"`
	Policy    string   `json:"policy"`
	Rules     []string `json:"rules"`
	RawError  string   `json:"raw_error,omitempty"`
}

// HostTopologyTarget is the declarative baseline for host_topology.
type HostTopologyTarget struct {
	LANIPs                 []string        `json:"lan_ips"`
	Listeners              []Listener      `json:"listeners"`
	Nftables               *NftablesTarget `json:"nftables,omitempty"`
	FstabMounts            []FstabMount    `json:"fstab_mounts"`
	ExcludedFSTypes        []string        `json:"excluded_fstypes"`
	ExcludedTargetPrefixes []string        `json:"excluded_target_prefixes"`
	LiveMounts             []LiveMount     `json:"live_mounts"`
	SwapDevices            []SwapDevice    `json:"swap_devices"`
	DockerVolumes          []DockerVolume  `json:"docker_volumes"`
}

// HostTopologySnapshot is the read-only host snapshot for host_topology.
type HostTopologySnapshot struct {
	Listeners     []Listener        `json:"listeners"`
	Nftables      *NftablesActual   `json:"nftables,omitempty"`
	FstabMounts   []FstabMount      `json:"fstab_mounts"`
	LiveMounts    []LiveMountActual `json:"live_mounts"`
	SwapDevices   []SwapActual      `json:"swap_devices"`
	SwapLinks     map[string]string `json:"swap_links,omitempty"`
	DockerVolumes []DockerVolume    `json:"docker_volumes"`
}

// LiveMountActual represents one parsed line from findmnt.
type LiveMountActual struct {
	Target  string   `json:"target"`
	Source  string   `json:"source"`
	FSType  string   `json:"fstype"`
	Options []string `json:"options"`
}

// SwapActual represents one parsed line from swapon --show --bytes.
type SwapActual struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	SizeBytes int64  `json:"size_bytes"`
}

// stripAddrZone removes an interface zone suffix (e.g. "127.0.0.53%lo" -> "127.0.0.53")
// so bind addresses from Linux `ss -tlnp` parse and compare consistently.
func stripAddrZone(addr string) string {
	base, _, _ := strings.Cut(addr, "%")
	return base
}

func isWildcardBindAddr(addr string) bool {
	if addr == "*" {
		return true
	}
	if strings.Contains(addr, "%") {
		return false
	}
	ip, err := netip.ParseAddr(addr)
	return err == nil && ip.Unmap().IsUnspecified()
}

// ClassifyScope maps a bind address to loopback, lan, or public.
func ClassifyScope(addr string, lanIPs map[string]bool) string {
	base := stripAddrZone(addr)
	switch base {
	case "127.0.0.1", "::1", "::ffff:127.0.0.1":
		return ScopeLoopback
	case "0.0.0.0", "::", "*":
		return ScopePublic
	}
	if lanIPs[base] || lanIPs[addr] {
		return ScopeLAN
	}
	ip, err := netip.ParseAddr(base)
	if err != nil {
		return ScopePublic
	}
	ip = ip.Unmap()
	if ip.IsLoopback() {
		return ScopeLoopback
	}
	if ip.IsUnspecified() {
		return ScopePublic
	}
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return ScopeLAN
	}
	return ScopePublic
}

func isValidBindAddr(addr string) bool {
	if addr == "*" {
		return true
	}
	base, zone, hasZone := strings.Cut(addr, "%")
	if hasZone && (zone == "" || strings.ContainsAny(zone, "% \t\r\n")) {
		return false
	}
	_, err := netip.ParseAddr(base)
	return err == nil
}

func lanIPSet(ips []string) map[string]bool {
	out := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if s := strings.TrimSpace(ip); s != "" {
			out[s] = true
		}
	}
	return out
}

// ValidateHostTopology validates the declarative host_topology baseline.
func ValidateHostTopology(target *HostTopologyTarget) []ValidationIssue {
	if target == nil {
		return nil
	}
	var issues []ValidationIssue
	add := func(t, msg string) {
		issues = append(issues, ValidationIssue{Domain: DomainHostTopology, Target: t, Message: msg})
	}

	lanSet := lanIPSet(target.LANIPs)
	for _, ip := range target.LANIPs {
		if _, err := netip.ParseAddr(ip); err != nil {
			add("lan_ips", fmt.Sprintf("invalid IP address %q", ip))
		}
	}

	seenListeners := make(map[string]bool, len(target.Listeners))
	for i, l := range target.Listeners {
		label := fmt.Sprintf("listeners[%d](%s:%s:%d)", i, l.Scope, l.Addr, l.Port)
		if l.Port < 1 || l.Port > 65535 {
			add(label, fmt.Sprintf("port %d out of range 1..65535", l.Port))
			continue
		}
		if !isValidBindAddr(l.Addr) {
			add(label, fmt.Sprintf("invalid bind address %q", l.Addr))
			continue
		}
		if strings.TrimSpace(l.Process) == "" {
			add(label, "process must be non-empty")
		}
		if l.Scope != ScopeLoopback && l.Scope != ScopeLAN && l.Scope != ScopePublic && l.Scope != ScopeWildcard {
			add(label, fmt.Sprintf("invalid scope %q", l.Scope))
			continue
		}
		baseAddr := stripAddrZone(l.Addr)
		actualScope := ClassifyScope(l.Addr, lanSet)
		if l.Scope == ScopeLAN && !lanSet[baseAddr] && !lanSet[l.Addr] {
			add(label, fmt.Sprintf("addr %q is not listed in lan_ips", l.Addr))
		} else if l.Scope == ScopeWildcard {
			if !isWildcardBindAddr(l.Addr) {
				add(label, fmt.Sprintf("wildcard scope requires 0.0.0.0, ::, or *, got %q", l.Addr))
			}
		} else if actualScope != l.Scope {
			add(label, fmt.Sprintf("addr %q classifies as %q, not %q", l.Addr, actualScope, l.Scope))
		}
		key := listenerKey(l)
		if seenListeners[key] {
			add(label, "duplicate listener entry")
		}
		seenListeners[key] = true
	}

	if n := target.Nftables; n != nil {
		if !IsValidNftablesTable(n.Table) {
			add("nftables_baseline.table", fmt.Sprintf("invalid nftables table %q", n.Table))
		}
		if !IsValidNftablesChain(n.Chain) {
			add("nftables_baseline.chain", fmt.Sprintf("invalid nftables chain %q", n.Chain))
		}
		if !nftValidChainType[n.ChainType] {
			add("nftables_baseline.chain_type", fmt.Sprintf("invalid chain_type %q (allowed: filter, nat, route)", n.ChainType))
		}
		if !nftValidHooks[n.Hook] {
			add("nftables_baseline.hook", fmt.Sprintf("invalid hook %q (allowed: input, forward, output, prerouting, postrouting, ingress, egress)", n.Hook))
		}
		if !nftPriorityRe.MatchString(n.Priority) {
			add("nftables_baseline.priority", fmt.Sprintf("invalid priority %q (must be non-empty without whitespace or semicolon)", n.Priority))
		}
		if n.Policy != "drop" {
			add("nftables_baseline.policy", fmt.Sprintf("policy must be \"drop\", got %q", n.Policy))
		}
		if len(n.Rules) == 0 {
			add("nftables_baseline.rules", "must be non-empty")
		} else {
			for i, r := range n.Rules {
				if strings.TrimSpace(r) == "" {
					add(fmt.Sprintf("nftables_baseline.rules[%d]", i), "rule must be non-empty")
				}
			}
		}
	}

	if len(target.FstabMounts) == 0 {
		add("fstab_mounts", "must be non-empty")
	}
	seenFstab := make(map[string]bool, len(target.FstabMounts))
	for i, m := range target.FstabMounts {
		label := fmt.Sprintf("fstab_mounts[%d](%s)", i, m.Target)
		if strings.TrimSpace(m.Target) == "" || strings.TrimSpace(m.Source) == "" || strings.TrimSpace(m.FSType) == "" || strings.TrimSpace(m.Options) == "" {
			add(label, "target, source, fstype, and options must be non-empty")
		}
		if slices.Contains(splitOptions(m.Options), "noauto") {
			add(label, "options must not contain 'noauto'")
		}
		if seenFstab[m.Target] {
			add(label, "duplicate fstab target")
		}
		seenFstab[m.Target] = true
	}

	if len(target.LiveMounts) == 0 {
		add("live_mounts", "must be non-empty")
	}
	seenLive := make(map[string]bool, len(target.LiveMounts))
	for i, m := range target.LiveMounts {
		label := fmt.Sprintf("live_mounts[%d](%s)", i, m.Target)
		if strings.TrimSpace(m.Target) == "" || strings.TrimSpace(m.Source) == "" || strings.TrimSpace(m.FSType) == "" {
			add(label, "target, source, and fstype must be non-empty")
		}
		if seenLive[m.Target] {
			add(label, "duplicate live mount target")
		}
		seenLive[m.Target] = true
	}

	seenSwap := make(map[string]bool, len(target.SwapDevices))
	maxGiB := float64(math.MaxInt64 / bytesPerGiB)
	for i, s := range target.SwapDevices {
		label := fmt.Sprintf("swap_devices[%d](%s)", i, s.Name)
		if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.Type) == "" {
			add(label, "name and type must be non-empty")
		}
		if math.IsNaN(s.MinSizeGiB) || math.IsInf(s.MinSizeGiB, 0) {
			add(label, fmt.Sprintf("min_size_gib must be finite and > 0, got %v", s.MinSizeGiB))
		} else if s.MinSizeGiB < 0 {
			add(label, fmt.Sprintf("min_size_gib must be > 0, got %v", s.MinSizeGiB))
		} else if s.MinSizeGiB > maxGiB {
			add(label, fmt.Sprintf("min_size_gib %v overflows int64 bytes", s.MinSizeGiB))
		}
		if s.MinSizeGB < 0 {
			add(label, fmt.Sprintf("min_size_gb must be >= 1, got %d", s.MinSizeGB))
		}
		if s.MinSizeGB > 0 && s.MinSizeGiB > 0 && !math.IsNaN(s.MinSizeGiB) && !math.IsInf(s.MinSizeGiB, 0) {
			if math.Abs(float64(s.MinSizeGB)-s.MinSizeGiB) > 1e-9 {
				add(label, fmt.Sprintf("conflicting min_size_gb (%d) and min_size_gib (%v)", s.MinSizeGB, s.MinSizeGiB))
			}
		}
		if s.MinSizeBytes < 0 {
			add(label, fmt.Sprintf("min_size_bytes must be >= 0, got %d", s.MinSizeBytes))
		}
		if s.MinSizeGB == 0 && s.MinSizeGiB == 0 && s.MinSizeBytes == 0 {
			add(label, "min_size_gb or min_size_gib must be > 0")
		}
		if math.IsNaN(s.NominalSizeGiB) || math.IsInf(s.NominalSizeGiB, 0) || s.NominalSizeGiB < 0 {
			add(label, fmt.Sprintf("nominal_size_gib must be finite and >= 0, got %v", s.NominalSizeGiB))
		}
		if seenSwap[s.Name] {
			add(label, "duplicate swap device")
		}
		seenSwap[s.Name] = true
	}

	seenVol := make(map[string]bool, len(target.DockerVolumes))
	for i, v := range target.DockerVolumes {
		label := fmt.Sprintf("docker_volumes[%d](%s)", i, v.Name)
		if strings.TrimSpace(v.Name) == "" || strings.TrimSpace(v.Driver) == "" {
			add(label, "name and driver must be non-empty")
		}
		switch v.Lifecycle {
		case "", VolumeLifecycleActive, VolumeLifecycleRollbackRetained, VolumeLifecycleUnmountedReview:
		default:
			add(label, fmt.Sprintf("invalid lifecycle %q (allowed: %s, %s, %s)",
				v.Lifecycle, VolumeLifecycleActive, VolumeLifecycleRollbackRetained, VolumeLifecycleUnmountedReview))
		}
		if v.RetainUntil != "" {
			if parsed, err := time.Parse("2006-01-02", v.RetainUntil); err != nil || parsed.Format("2006-01-02") != v.RetainUntil {
				add(label, fmt.Sprintf("invalid retain_until date %q (expected YYYY-MM-DD)", v.RetainUntil))
			}
		}
		if seenVol[v.Name] {
			add(label, "duplicate docker volume")
		}
		seenVol[v.Name] = true
	}

	return issues
}

func splitOptions(raw string) []string {
	parts := strings.Split(raw, ",")
	seen := make(map[string]bool, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	slices.Sort(out)
	return out
}

// ParseSSTlnp parses `ss -tlnp` stdout into sorted normalized Listener records.
func ParseSSTlnp(text string, lanIPs []string) ([]Listener, error) {
	lanSet := lanIPSet(lanIPs)
	byKey := make(map[string]Listener)
	procsByKey := make(map[string]map[string]bool)

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if fields[0] != "LISTEN" {
			continue
		}
		if len(fields) < 5 {
			return nil, fmt.Errorf("malformed ss -tlnp line: %q", line)
		}
		rawAddr, portStr, ok := strings.CutLast(fields[3], ":")
		if !ok {
			return nil, fmt.Errorf("malformed local addr:port in ss -tlnp: %q", fields[3])
		}
		addr := stripAddrZone(strings.Trim(rawAddr, "[]"))
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid TCP port in ss -tlnp: %q", portStr)
		}
		scope := ClassifyScope(addr, lanSet)
		key := fmt.Sprintf("%s|%s|%d", scope, addr, port)
		if procsByKey[key] == nil {
			procsByKey[key] = make(map[string]bool)
		}
		if len(fields) > 5 {
			procCol := strings.Join(fields[5:], " ")
			matches := ssProcNameRe.FindAllStringSubmatch(procCol, -1)
			if len(matches) == 0 {
				procsByKey[key]["<unknown>"] = true
			}
			for _, m := range matches {
				procsByKey[key][m[1]] = true
			}
		} else {
			procsByKey[key]["<unknown>"] = true
		}
		byKey[key] = Listener{Scope: scope, Addr: addr, Port: port}
	}

	keys := slices.Sorted(maps.Keys(byKey))
	out := make([]Listener, 0, len(keys))
	for _, k := range keys {
		l := byKey[k]
		names := slices.Sorted(maps.Keys(procsByKey[k]))
		l.Process = strings.Join(names, ",")
		out = append(out, l)
	}
	return out, nil
}

// ParseFstab parses /etc/fstab ignoring comments and noauto entries.
func ParseFstab(text string) ([]FstabMount, error) {
	seen := make(map[string]bool)
	var out []FstabMount
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return nil, fmt.Errorf("malformed /etc/fstab line: %q", line)
		}
		opts := splitOptions(fields[3])
		if slices.Contains(opts, "noauto") {
			continue
		}
		target := fields[1]
		if seen[target] {
			return nil, fmt.Errorf("duplicate /etc/fstab target %q", target)
		}
		seen[target] = true
		out = append(out, FstabMount{
			Source:  fields[0],
			Target:  target,
			FSType:  fields[2],
			Options: strings.Join(opts, ","),
		})
	}
	slices.SortFunc(out, func(a, b FstabMount) int {
		return strings.Compare(a.Target, b.Target)
	})
	return out, nil
}

// ParseFindmnt parses `findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS` stdout.
// When Linux reports stacked/overmounted targets, the top-most (last) entry wins.
func ParseFindmnt(text string, excludedFSTypes, excludedPrefixes []string) ([]LiveMountActual, error) {
	exclFS := make(map[string]bool, len(excludedFSTypes))
	for _, fs := range excludedFSTypes {
		exclFS[fs] = true
	}
	byTarget := make(map[string]LiveMountActual)
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return nil, fmt.Errorf("malformed findmnt line: %q", line)
		}
		target, source, fsType, rawOpts := fields[0], fields[1], fields[2], fields[3]
		if exclFS[fsType] {
			continue
		}
		skip := false
		for _, prefix := range excludedPrefixes {
			if strings.HasPrefix(target, prefix) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		byTarget[target] = LiveMountActual{
			Target:  target,
			Source:  source,
			FSType:  fsType,
			Options: splitOptions(rawOpts),
		}
	}
	out := make([]LiveMountActual, 0, len(byTarget))
	for _, m := range byTarget {
		out = append(out, m)
	}
	slices.SortFunc(out, func(a, b LiveMountActual) int {
		return strings.Compare(a.Target, b.Target)
	})
	return out, nil
}

// ParseSwapon parses `swapon --show --bytes` stdout.
func ParseSwapon(text string) ([]SwapActual, error) {
	var out []SwapActual
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if strings.EqualFold(fields[0], "NAME") {
			continue
		}
		if len(fields) < 3 {
			return nil, fmt.Errorf("malformed swapon line: %q", line)
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			return nil, fmt.Errorf("invalid swap size %q in line %q", fields[2], line)
		}
		out = append(out, SwapActual{
			Name:      fields[0],
			Type:      fields[1],
			SizeBytes: size,
		})
	}
	slices.SortFunc(out, func(a, b SwapActual) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// ParseDockerVolumes parses `docker volume ls --format "{{.Name}}\t{{.Driver}}"` stdout.
func ParseDockerVolumes(text string) ([]DockerVolume, error) {
	var out []DockerVolume
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		name, driver, ok := strings.Cut(line, "\t")
		if !ok || strings.TrimSpace(name) == "" || strings.TrimSpace(driver) == "" {
			return nil, fmt.Errorf("malformed docker volume line: %q", line)
		}
		out = append(out, DockerVolume{
			Name:   strings.TrimSpace(name),
			Driver: strings.TrimSpace(driver),
		})
	}
	slices.SortFunc(out, func(a, b DockerVolume) int {
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// ParseNftListTable parses `nft list table <family> <name>` output strictly
// with balanced brace depth, unquoted comment stripping, and exact header matching.
func ParseNftListTable(raw, expectedTable, expectedChain string) (*NftablesActual, error) {
	if !IsValidNftablesTable(expectedTable) {
		return nil, fmt.Errorf("invalid expected nftables table %q", expectedTable)
	}
	if !IsValidNftablesChain(expectedChain) {
		return nil, fmt.Errorf("invalid expected nftables chain %q", expectedChain)
	}
	family, name, ok := strings.Cut(expectedTable, " ")
	if !ok {
		return nil, fmt.Errorf("invalid expected nftables table %q", expectedTable)
	}
	tableRe := regexp.MustCompile(`^table\s+` + regexp.QuoteMeta(family) + `\s+` + regexp.QuoteMeta(name) + `\s*\{$`)
	chainRe := regexp.MustCompile(`^chain\s+` + regexp.QuoteMeta(expectedChain) + `\s*\{$`)

	depth := 0
	inTargetTable := false
	targetTableDepth := 0
	foundTargetTable := false
	inTargetChain := false
	targetChainDepth := 0
	foundTargetChain := false

	type baseChainHeader struct {
		chainType string
		hook      string
		priority  string
		policy    string
	}
	var baseChain *baseChainHeader
	var rules []string
	var multilineRule []string

	for _, rawLine := range strings.Split(raw, "\n") {
		line, opens, closes, err := stripNftCommentAndCountBraces(rawLine)
		if err != nil {
			return nil, err
		}
		if line == "" {
			continue
		}

		prevDepth := depth
		if prevDepth == 0 && tableRe.MatchString(line) {
			if foundTargetTable {
				return nil, fmt.Errorf("duplicate nftables table %q", expectedTable)
			}
			foundTargetTable = true
			inTargetTable = true
			targetTableDepth = prevDepth + opens - closes
			depth = targetTableDepth
			if targetTableDepth != 1 {
				return nil, fmt.Errorf("unexpected brace layout for table %q: %q", expectedTable, rawLine)
			}
			continue
		}

		if inTargetTable && prevDepth == targetTableDepth && chainRe.MatchString(line) {
			if foundTargetChain {
				return nil, fmt.Errorf("duplicate nftables chain %q in table %q", expectedChain, expectedTable)
			}
			foundTargetChain = true
			inTargetChain = true
			targetChainDepth = prevDepth + opens - closes
			depth = targetChainDepth
			if targetChainDepth != targetTableDepth+1 {
				return nil, fmt.Errorf("unexpected brace layout for chain %q: %q", expectedChain, rawLine)
			}
			continue
		}

		newDepth := prevDepth + opens - closes
		if newDepth < 0 {
			return nil, fmt.Errorf("unbalanced closing brace in nftables output: %q", rawLine)
		}

		if inTargetChain {
			if newDepth < targetChainDepth {
				if len(multilineRule) > 0 {
					return nil, fmt.Errorf("unclosed multi-line rule in nftables chain %q", expectedChain)
				}
				inTargetChain = false
				if newDepth < targetTableDepth {
					inTargetTable = false
				}
			} else if len(multilineRule) > 0 {
				multilineRule = append(multilineRule, line)
				if newDepth == targetChainDepth {
					rules = append(rules, normalizeNftRule(strings.Join(multilineRule, " ")))
					multilineRule = nil
				}
			} else if prevDepth == targetChainDepth && newDepth > targetChainDepth {
				multilineRule = append(multilineRule, line)
			} else if prevDepth == targetChainDepth && newDepth == targetChainDepth {
				if strings.HasPrefix(line, "type ") && strings.Contains(line, " hook ") {
					if baseChain != nil {
						return nil, fmt.Errorf("duplicate base-chain header in nftables chain %q", expectedChain)
					}
					match := nftBaseChainRe.FindStringSubmatch(line)
					if match == nil {
						return nil, fmt.Errorf("malformed nftables base-chain header: %q", line)
					}
					if !nftValidChainType[match[1]] {
						return nil, fmt.Errorf("invalid nftables chain type %q", match[1])
					}
					if !nftValidHooks[match[2]] {
						return nil, fmt.Errorf("invalid nftables hook %q", match[2])
					}
					baseChain = &baseChainHeader{
						chainType: match[1],
						hook:      match[2],
						priority:  match[3],
						policy:    match[4],
					}
				} else {
					rules = append(rules, normalizeNftRule(line))
				}
			}
		} else if inTargetTable && newDepth < targetTableDepth {
			inTargetTable = false
		}

		depth = newDepth
	}

	if depth != 0 {
		return nil, fmt.Errorf("unbalanced braces in nftables output (final depth=%d)", depth)
	}
	if !foundTargetTable {
		return nil, fmt.Errorf("nftables table %q not found", expectedTable)
	}
	if !foundTargetChain {
		return nil, fmt.Errorf("nftables chain %q not found in table %q", expectedChain, expectedTable)
	}
	if baseChain == nil {
		return nil, fmt.Errorf("nftables base-chain declaration not found for %s chain %s", expectedTable, expectedChain)
	}

	return &NftablesActual{
		Table:     expectedTable,
		Chain:     expectedChain,
		ChainType: baseChain.chainType,
		Hook:      baseChain.hook,
		Priority:  baseChain.priority,
		Policy:    baseChain.policy,
		Rules:     rules,
	}, nil
}

func stripNftCommentAndCountBraces(rawLine string) (string, int, int, error) {
	var b strings.Builder
	b.Grow(len(rawLine))
	inQuote := false
	escaped := false
	opens := 0
	closes := 0
	for _, r := range rawLine {
		if escaped {
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && inQuote {
			b.WriteRune(r)
			escaped = true
			continue
		}
		if r == '"' {
			inQuote = !inQuote
			b.WriteRune(r)
			continue
		}
		if !inQuote {
			if r == '#' {
				break
			}
			if r == '{' {
				opens++
			} else if r == '}' {
				closes++
			}
		}
		b.WriteRune(r)
	}
	if inQuote {
		return "", 0, 0, fmt.Errorf("unterminated string quote in nftables output: %q", rawLine)
	}
	return strings.TrimSpace(b.String()), opens, closes, nil
}

func normalizeNftRule(rule string) string {
	var b strings.Builder
	b.Grow(len(rule))
	inQuote := false
	escaped := false
	pendingSpace := false
	for _, r := range strings.TrimSpace(rule) {
		if escaped {
			if pendingSpace && b.Len() > 0 {
				b.WriteByte(' ')
			}
			pendingSpace = false
			b.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && inQuote {
			b.WriteRune(r)
			escaped = true
			continue
		}
		if r == '"' {
			if pendingSpace && b.Len() > 0 {
				b.WriteByte(' ')
			}
			pendingSpace = false
			inQuote = !inQuote
			b.WriteRune(r)
			continue
		}
		if !inQuote && (r == ' ' || r == '\t' || r == '\r' || r == '\n') {
			pendingSpace = true
			continue
		}
		if pendingSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pendingSpace = false
		b.WriteRune(r)
	}
	s := b.String()
	for !inQuote && strings.HasSuffix(s, ";") {
		s = strings.TrimSpace(strings.TrimSuffix(s, ";"))
	}
	return s
}

// CompareHostTopology compares expected host_topology baseline against a live snapshot.
func CompareHostTopology(target *HostTopologyTarget, actual *HostTopologySnapshot) DomainResult {
	res := DomainResult{Domain: DomainHostTopology, Diffs: []Diff{}}
	if target == nil || actual == nil {
		if target != nil && actual == nil {
			addDiff(&res, "snapshot", "host_topology", "snapshot", "missing", "present", "<missing>")
		}
		res.ComputeStatus()
		return res
	}

	compareListeners(&res, target, actual.Listeners)
	compareNftables(&res, target.Nftables, actual.Nftables)
	compareFstabMounts(&res, target.FstabMounts, actual.FstabMounts)
	compareLiveMounts(&res, target, actual.LiveMounts)
	compareSwap(&res, target.SwapDevices, actual.SwapDevices, actual.SwapLinks)
	compareDockerVolumes(&res, target.DockerVolumes, actual.DockerVolumes)

	res.ComputeStatus()
	return res
}

// canonicalListenerScope treats wildcard and public identically when matching
// declared baseline entries against `ss -tlnp` output (which emits 0.0.0.0/::/*).
func canonicalListenerScope(scope string) string {
	if scope == ScopeWildcard {
		return ScopePublic
	}
	return scope
}

func listenerKey(l Listener) string {
	return fmt.Sprintf("%s|%s|%d", canonicalListenerScope(l.Scope), stripAddrZone(l.Addr), l.Port)
}

func compareListeners(res *DomainResult, target *HostTopologyTarget, actual []Listener) {
	exp := make(map[string]Listener, len(target.Listeners))
	for _, l := range target.Listeners {
		exp[listenerKey(l)] = l
	}
	lanSet := lanIPSet(target.LANIPs)
	act := make(map[string]Listener, len(actual))
	for _, l := range actual {
		scope := l.Scope
		if scope == "" {
			scope = ClassifyScope(l.Addr, lanSet)
		}
		l.Scope = scope
		act[listenerKey(l)] = l
	}
	for k, e := range exp {
		label := fmt.Sprintf("%s:%s:%d", e.Scope, e.Addr, e.Port)
		a, ok := act[k]
		if !ok {
			addDiff(res, "listeners", label, "present", "missing", e.Process, "<missing>")
			continue
		}
		if e.Process != a.Process {
			addDiff(res, "listeners", label, "process", "drifted", e.Process, a.Process)
			continue
		}
		res.Matched++
	}
	for k, a := range act {
		if _, ok := exp[k]; !ok {
			label := fmt.Sprintf("%s:%s:%d", a.Scope, a.Addr, a.Port)
			addDiff(res, "listeners", label, "present", "unexpected", "<absent>", a.Process)
		}
	}
}

func compareNftables(res *DomainResult, expected *NftablesTarget, actual *NftablesActual) {
	if expected == nil {
		return
	}
	nftTarget := expected.Table + "." + expected.Chain
	if actual == nil {
		addDiff(res, "nftables", nftTarget, "present", "missing", "present", "<missing>")
		return
	}
	if actual.RawError != "" {
		addDiff(res, "nftables", nftTarget, "collect", "failed", "ok", actual.RawError)
		return
	}

	drifted := false
	if expected.Table != actual.Table {
		addDiff(res, "nftables", nftTarget, "table", "drifted", expected.Table, actual.Table)
		drifted = true
	}
	if expected.Chain != actual.Chain {
		addDiff(res, "nftables", nftTarget, "chain", "drifted", expected.Chain, actual.Chain)
		drifted = true
	}
	if expected.ChainType != actual.ChainType {
		addDiff(res, "nftables", nftTarget, "chain_type", "drifted", expected.ChainType, actual.ChainType)
		drifted = true
	}
	if expected.Hook != actual.Hook {
		addDiff(res, "nftables", nftTarget, "hook", "drifted", expected.Hook, actual.Hook)
		drifted = true
	}
	if expected.Priority != actual.Priority {
		addDiff(res, "nftables", nftTarget, "priority", "drifted", expected.Priority, actual.Priority)
		drifted = true
	}
	if expected.Policy != actual.Policy {
		addDiff(res, "nftables", nftTarget, "policy", "drifted", expected.Policy, actual.Policy)
		drifted = true
	}

	expRules := make([]string, 0, len(expected.Rules))
	expCounts := make(map[string]int, len(expected.Rules))
	for _, r := range expected.Rules {
		nr := normalizeNftRule(r)
		expRules = append(expRules, nr)
		expCounts[nr]++
	}
	actRules := make([]string, 0, len(actual.Rules))
	actCounts := make(map[string]int, len(actual.Rules))
	for _, r := range actual.Rules {
		nr := normalizeNftRule(r)
		actRules = append(actRules, nr)
		actCounts[nr]++
	}

	for _, rule := range slices.Sorted(maps.Keys(expCounts)) {
		ec := expCounts[rule]
		ac := actCounts[rule]
		if ac == 0 {
			addDiff(res, "nftables", nftTarget, "missing_rule", "missing", rule, "<missing>")
			drifted = true
		} else if ac < ec {
			addDiff(res, "nftables", nftTarget, "missing_rule", "missing",
				fmt.Sprintf("count=%d (%s)", ec, rule), fmt.Sprintf("count=%d (%s)", ac, rule))
			drifted = true
		} else if ac > ec {
			addDiff(res, "nftables", nftTarget, "duplicate_rule", "drifted",
				fmt.Sprintf("count=%d (%s)", ec, rule), fmt.Sprintf("count=%d (%s)", ac, rule))
			drifted = true
		}
	}
	for _, rule := range slices.Sorted(maps.Keys(actCounts)) {
		if expCounts[rule] == 0 {
			addDiff(res, "nftables", nftTarget, "unexpected_rule", "unexpected", "<absent>", rule)
			drifted = true
		}
	}
	if maps.Equal(expCounts, actCounts) && !slices.Equal(expRules, actRules) {
		addDiff(res, "nftables", nftTarget, "rule_order", "drifted",
			strings.Join(expRules, "; "), strings.Join(actRules, "; "))
		drifted = true
	}

	if !drifted {
		res.Matched++
	}
}

func compareFstabMounts(res *DomainResult, expected, actual []FstabMount) {
	exp := make(map[string]FstabMount, len(expected))
	for _, m := range expected {
		exp[m.Target] = m
	}
	act := make(map[string]FstabMount, len(actual))
	for _, m := range actual {
		act[m.Target] = m
	}
	for target, e := range exp {
		a, ok := act[target]
		if !ok {
			addDiff(res, "fstab_mounts", target, "present", "missing", e.Source, "<missing>")
			continue
		}
		drifted := false
		if e.Source != a.Source {
			addDiff(res, "fstab_mounts", target, "source", "drifted", e.Source, a.Source)
			drifted = true
		}
		if e.FSType != a.FSType {
			addDiff(res, "fstab_mounts", target, "fstype", "drifted", e.FSType, a.FSType)
			drifted = true
		}
		eOpts := strings.Join(splitOptions(e.Options), ",")
		aOpts := strings.Join(splitOptions(a.Options), ",")
		if eOpts != aOpts {
			addDiff(res, "fstab_mounts", target, "options", "drifted", eOpts, aOpts)
			drifted = true
		}
		if !drifted {
			res.Matched++
		}
	}
	for target, a := range act {
		if _, ok := exp[target]; !ok {
			addDiff(res, "fstab_mounts", target, "present", "unexpected", "<absent>", a.Source)
		}
	}
}

func compareLiveMounts(res *DomainResult, target *HostTopologyTarget, actual []LiveMountActual) {
	exclFS := make(map[string]bool, len(target.ExcludedFSTypes))
	for _, fs := range target.ExcludedFSTypes {
		exclFS[fs] = true
	}
	exp := make(map[string]LiveMount, len(target.LiveMounts))
	for _, m := range target.LiveMounts {
		exp[m.Target] = m
	}
	act := make(map[string]LiveMountActual, len(actual))
	for _, m := range actual {
		if exclFS[m.FSType] {
			continue
		}
		skip := false
		for _, prefix := range target.ExcludedTargetPrefixes {
			if strings.HasPrefix(m.Target, prefix) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		act[m.Target] = m
	}
	for mTarget, e := range exp {
		a, ok := act[mTarget]
		if !ok {
			addDiff(res, "live_mounts", mTarget, "present", "missing", e.Source, "<missing>")
			continue
		}
		drifted := false
		if e.Source != a.Source {
			addDiff(res, "live_mounts", mTarget, "source", "drifted", e.Source, a.Source)
			drifted = true
		}
		if e.FSType != a.FSType {
			addDiff(res, "live_mounts", mTarget, "fstype", "drifted", e.FSType, a.FSType)
			drifted = true
		}
		optSet := make(map[string]bool, len(a.Options))
		for _, o := range a.Options {
			optSet[strings.TrimSpace(o)] = true
		}
		for _, req := range e.RequiredOptions {
			if !optSet[strings.TrimSpace(req)] {
				addDiff(res, "live_mounts", mTarget, "required_option", "drifted", req, strings.Join(a.Options, ","))
				drifted = true
			}
		}
		if !drifted {
			res.Matched++
		}
	}
	for mTarget, a := range act {
		if _, ok := exp[mTarget]; !ok {
			addDiff(res, "live_mounts", mTarget, "present", "unexpected", "<absent>", a.Source)
		}
	}
}

func compareSwap(res *DomainResult, expected []SwapDevice, actual []SwapActual, links map[string]string) {
	// Reverse map /dev/dm-N -> /dev/mapper/... so LVM swap matches stable inventory paths.
	rev := make(map[string]string, len(links))
	for mapperPath, resolved := range links {
		rev[resolved] = mapperPath
	}
	act := make(map[string]SwapActual, len(actual))
	for _, s := range actual {
		name := s.Name
		if mapped, ok := rev[name]; ok {
			name = mapped
		}
		s.Name = name
		act[name] = s
	}
	exp := make(map[string]SwapDevice, len(expected))
	for _, s := range expected {
		exp[s.Name] = s
	}
	for name, e := range exp {
		a, ok := act[name]
		if !ok {
			addDiff(res, "swap_devices", name, "present", "missing", e.Type, "<missing>")
			continue
		}
		drifted := false
		if e.Type != a.Type {
			addDiff(res, "swap_devices", name, "type", "drifted", e.Type, a.Type)
			drifted = true
		}
		minBytes := e.effectiveMinSizeBytes()
		if a.SizeBytes < minBytes {
			addDiff(res, "swap_devices", name, "size_bytes", "drifted",
				fmt.Sprintf(">=%d", minBytes), strconv.FormatInt(a.SizeBytes, 10))
			drifted = true
		}
		if !drifted {
			res.Matched++
		}
	}
	for name, a := range act {
		if _, ok := exp[name]; !ok {
			addDiff(res, "swap_devices", name, "present", "unexpected", "<absent>", a.Type)
		}
	}
}

func compareDockerVolumes(res *DomainResult, expected, actual []DockerVolume) {
	exp := make(map[string]DockerVolume, len(expected))
	for _, v := range expected {
		exp[v.Name] = v
	}
	act := make(map[string]DockerVolume, len(actual))
	for _, v := range actual {
		act[v.Name] = v
	}
	for name, e := range exp {
		a, ok := act[name]
		if !ok {
			addDiff(res, "docker_volumes", name, "present", "missing", e.Driver, "<missing>")
			continue
		}
		if e.Driver != a.Driver {
			addDiff(res, "docker_volumes", name, "driver", "drifted", e.Driver, a.Driver)
			continue
		}
		res.Matched++
	}
	for name, a := range act {
		if _, ok := exp[name]; !ok {
			addDiff(res, "docker_volumes", name, "present", "unexpected", "<absent>", a.Driver)
		}
	}
}
