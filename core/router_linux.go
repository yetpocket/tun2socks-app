//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

func defaultTunName() string {
	return "tun2socks0"
}

func preflightPlatformChecks() error {
	return nil
}

func detectDefaultRoute() (string, int, string, error) {
	out, err := exec.Command("ip", "-4", "route", "show", "default").CombinedOutput()
	if err != nil {
		return "", 0, "", fmt.Errorf("failed to inspect default route: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return "", 0, "", errors.New("no default IPv4 route found")
	}
	fields := strings.Fields(lines[0])
	var ifaceName, gateway string
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" {
			gateway = fields[i+1]
		} else if fields[i] == "dev" {
			ifaceName = fields[i+1]
		}
	}
	if ifaceName == "" {
		return "", 0, "", errors.New("could not determine default network interface")
	}
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", 0, "", err
	}
	return ifaceName, iface.Index, gateway, nil
}

func configureTUNAndRoutes(
	cfg *Config,
	tunName string,
	physIface string,
	physIndex int,
	gateway string,
	proxyIPs []net.IP,
	logFn func(string),
) (*RouteState, error) {
	state := &RouteState{
		TunName:        tunName,
		TunIP:          cfg.TunIP,
		TunPeer:        cfg.TunPeer,
		PhysicalIface:  physIface,
		PhysicalIndex:  physIndex,
		DefaultGateway: gateway,
	}

	rollback := func(cause error) (*RouteState, error) {
		restoreTUNAndRoutes(state, logFn)
		return nil, cause
	}

	if err := runCmd("ip", "addr", "replace", cfg.TunIP+"/24", "dev", tunName); err != nil {
		return nil, fmt.Errorf("configure %s IP failed: %w", tunName, err)
	}
	if err := runCmd("ip", "link", "set", "dev", tunName, "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		return nil, fmt.Errorf("bring %s up failed: %w", tunName, err)
	}
	if tunIf, err := net.InterfaceByName(tunName); err == nil {
		state.TunIndex = tunIf.Index
	}

	if gateway != "" {
		added := map[string]bool{}
		addBypassCIDR := func(cidr string) {
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err != nil || ip == nil {
				return
			}
			v4 := ip.To4()
			if v4 == nil {
				return
			}
			canon := ipNet.String()
			if added[canon] {
				return
			}
			if ones, _ := ipNet.Mask.Size(); ones == 32 && isIPOnLocalSubnet(v4) {
				return
			}
			if err := runCmd("ip", "route", "replace", canon, "via", gateway, "dev", physIface); err != nil {
				logFn(fmt.Sprintf("Warning: failed to add bypass route for %s: %v", canon, err))
				return
			}
			added[canon] = true
			state.BypassIPs = append(state.BypassIPs, canon)
		}
		for _, ip := range proxyIPs {
			if v4 := ip.To4(); v4 != nil {
				addBypassCIDR(v4.String() + "/32")
			}
		}
		for _, cidr := range cfg.BypassCIDRs().V4 {
			addBypassCIDR(cidr)
		}
	}

	v4Routes, v6Routes, globalV4, globalV6 := cfg.TunnelRoutes()
	if globalV4 {
		if err := runCmd("ip", "route", "replace", "0.0.0.0/1", "dev", tunName); err != nil {
			return rollback(err)
		}
		if err := runCmd("ip", "route", "replace", "128.0.0.0/1", "dev", tunName); err != nil {
			return rollback(err)
		}
		state.GlobalV4 = true
		logFn(fmt.Sprintf("Installed global IPv4 routes (0.0.0.0/1, 128.0.0.0/1) -> %s", tunName))
	} else {
		for _, cidr := range v4Routes {
			if err := runCmd("ip", "route", "replace", cidr, "dev", tunName); err != nil {
				logFn(fmt.Sprintf("Warning: failed to add route %s: %v", cidr, err))
				continue
			}
			state.AppliedRoutes = append(state.AppliedRoutes, cidr)
		}
		if len(v4Routes) > 0 {
			logFn(fmt.Sprintf("Installed %d split IPv4 route(s) -> %s", len(v4Routes), tunName))
		}
	}

	if cfg.EnableIPv6 {
		if err := runCmd("ip", "-6", "addr", "replace", "fdfe:dcba:9876::1/64", "dev", tunName); err == nil {
			state.IPv6Enabled = true
			if globalV6 {
				if err1 := runCmd("ip", "-6", "route", "replace", "::/1", "dev", tunName); err1 == nil {
					if err2 := runCmd("ip", "-6", "route", "replace", "8000::/1", "dev", tunName); err2 == nil {
						state.GlobalV6 = true
					}
				}
			} else {
				for _, cidr := range v6Routes {
					if err := runCmd("ip", "-6", "route", "replace", cidr, "dev", tunName); err != nil {
						logFn(fmt.Sprintf("Warning: failed to add IPv6 route %s: %v", cidr, err))
						continue
					}
					state.AppliedRoutes = append(state.AppliedRoutes, cidr)
				}
			}
		}
	}

	// DNS: in global mode point the system resolver at the configured DNS servers.
	// In split mode only the DNS /32 routes are installed, so queries to those
	// servers go through the tunnel while the host's own resolver is left alone.
	dnsList := sanitizeDNS(cfg.DNS)
	if len(dnsList) > 0 && globalV4 {
		if err := writeLinuxResolvConf(dnsList); err == nil {
			state.AppliedDNS = dnsList
			logFn(fmt.Sprintf("Configured system DNS: %s", strings.Join(dnsList, ", ")))
		} else {
			logFn(fmt.Sprintf("Warning: failed to update /etc/resolv.conf: %v", err))
		}
	}
	return state, nil
}

// writeLinuxResolvConf backs up and rewrites /etc/resolv.conf with the given nameservers.
func writeLinuxResolvConf(dnsList []string) error {
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		orig, rerr := os.ReadFile("/etc/resolv.conf")
		if rerr == nil {
			_ = os.WriteFile("/etc/resolv.conf.tun2socks.bak", orig, 0o644)
		}
	}
	var sb strings.Builder
	sb.WriteString("# Managed by tun2socks-app\n")
	for _, ns := range dnsList {
		sb.WriteString("nameserver " + ns + "\n")
	}
	return os.WriteFile("/etc/resolv.conf", []byte(sb.String()), 0o644)
}

func restoreLinuxResolvConf() {
	if orig, err := os.ReadFile("/etc/resolv.conf.tun2socks.bak"); err == nil {
		_ = os.WriteFile("/etc/resolv.conf", orig, 0o644)
		_ = os.Remove("/etc/resolv.conf.tun2socks.bak")
	}
}

func restoreTUNAndRoutes(state *RouteState, logFn func(string)) {
	if state == nil {
		return
	}
	if state.TunName != "" {
		if state.GlobalV4 {
			_ = runCmd("ip", "route", "del", "0.0.0.0/1", "dev", state.TunName)
			_ = runCmd("ip", "route", "del", "128.0.0.0/1", "dev", state.TunName)
		}
		if state.GlobalV6 {
			_ = runCmd("ip", "-6", "route", "del", "::/1", "dev", state.TunName)
			_ = runCmd("ip", "-6", "route", "del", "8000::/1", "dev", state.TunName)
		}
		for _, cidr := range state.AppliedRoutes {
			if strings.Contains(cidr, ":") {
				_ = runCmd("ip", "-6", "route", "del", cidr, "dev", state.TunName)
			} else {
				_ = runCmd("ip", "route", "del", cidr, "dev", state.TunName)
			}
		}
	}
	for _, entry := range state.BypassIPs {
		route := entry
		if !strings.Contains(route, "/") {
			route += "/32"
		}
		_ = runCmd("ip", "route", "del", route)
	}
	if len(state.AppliedDNS) > 0 && state.GlobalV4 {
		restoreLinuxResolvConf()
	}
	logFn("Restored Linux routing table")
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
