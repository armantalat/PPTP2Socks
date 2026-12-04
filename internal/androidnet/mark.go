package androidnet

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	fwmarkExplicit         uint32 = 0x10000
	fwmarkProtectedFromVPN uint32 = 0x20000
	fwmarkPermissionSystem uint32 = 0xC0000
)

var ipRuleFwmarkRe = regexp.MustCompile(`fwmark\s+0x([0-9a-fA-F]+)/0x([0-9a-fA-F]+).*?\blookup\s+(\S+)`)

type ipRuleMatch struct {
	mark  uint32
	iface string
}

// ParseIPRule parses `ip rule` output to find the per-network explicit rule for iface
// (or auto-detects Wi-Fi / active data if iface is "" or "auto").
func ParseIPRule(output, iface string) (uint32, string, error) {
	auto := iface == "" || strings.EqualFold(iface, "auto")
	lines := strings.Split(output, "\n")
	var candidates []ipRuleMatch

	for _, line := range lines {
		line = strings.TrimSpace(line)
		m := ipRuleFwmarkRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		val64, err1 := strconv.ParseUint(m[1], 16, 32)
		mask64, err2 := strconv.ParseUint(m[2], 16, 32)
		if err1 != nil || err2 != nil {
			continue
		}
		val := uint32(val64)
		mask := uint32(mask64)
		ruleIface := m[3]

		// Skip uid-specific rules when looking for the general network rule
		if strings.Contains(line, "uidrange") {
			continue
		}
		// Match explicit network rules: 0x1XXXX/0x1ffff or 0xdXXXX/0xdffff
		if (mask != 0x1ffff && mask != 0xdffff) || (val&0x10000) == 0 {
			continue
		}
		if ruleIface == "local_network" || ruleIface == "dummy0" {
			continue
		}
		netID := val & 0xFFFF
		if netID == 0 {
			continue
		}
		mark := netID | fwmarkExplicit | fwmarkProtectedFromVPN | fwmarkPermissionSystem
		if !auto && ruleIface == iface {
			return mark, ruleIface, nil
		}
		if auto {
			candidates = append(candidates, ipRuleMatch{mark: mark, iface: ruleIface})
		}
	}

	if auto && len(candidates) > 0 {
		// Prefer wlan* over cellular
		for _, c := range candidates {
			if strings.HasPrefix(c.iface, "wlan") {
				return c.mark, c.iface, nil
			}
		}
		return candidates[0].mark, candidates[0].iface, nil
	}

	return 0, "", fmt.Errorf("no matching fwmark 0x1XXXX/0x1ffff rule found for interface %q", iface)
}

// ParseMarkValue parses a user-supplied fwmark string ("0" or hex/dec integer).
func ParseMarkValue(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid fwmark %q: %w", s, err)
	}
	return uint32(v), nil
}
