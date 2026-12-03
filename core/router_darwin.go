//go:build darwin

package main

import (
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

func defaultTunName() string {
	// Passing "utun" lets the macOS kernel assign the next free utunN device.
	return "utun"
}

func preflightPlatformChecks() error {
	return nil
}

func detectDefaultRoute() (string, int, string, error) {
	out, err := exec.Command("route", "-n", "get", "default").CombinedOutput()
	if err != nil {
		return "", 0, "", fmt.Errorf("failed to inspect default route (is network connected?): %w (%s)", err, strings.TrimSpace(string(out)))
	}

	var ifaceName, gateway string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			ifaceName = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		} else if strings.HasPrefix(line, "gateway:") {
			gateway = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		}
	}

	if ifaceName == "" {
		return "", 0, "", errors.New("could not determine default network interface on macOS")
	}
	if strings.HasPrefix(ifaceName, "utun") {
		return "", 0, "", fmt.Errorf("default route currently points to %s; disconnect any conflicting VPN first", ifaceName)
	}

	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return "", 0, "", fmt.Errorf("interface %s lookup failed: %w", ifaceName, err)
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

	// 1. Bring up utun interface with point-to-point IPv4 address.
	if err := runCmd("ifconfig", tunName, "inet", cfg.TunIP, cfg.TunPeer, "netmask", "255.255.255.0", "mtu", strconv.Itoa(cfg.MTU), "up"); err != nil {
		return nil, fmt.Errorf("configure %s IPv4 failed: %w", tunName, err)
	}
	if tunIf, err := net.InterfaceByName(tunName); err == nil {
		state.TunIndex = tunIf.Index
	}
	logFn(fmt.Sprintf("Configured %s (%s -> %s, MTU %d)", tunName, cfg.TunIP, cfg.TunPeer, cfg.MTU))

	// 2. Add bypass route(s) so the SOCKS5 server IP and any explicit bypass CIDRs
	//    never loop back into TUN. Skip host IPs already reachable on a local subnet.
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
			ones, _ := ipNet.Mask.Size()
			if ones == 32 {
				if isIPOnLocalSubnet(v4) {
					return
				}
				ipStr := v4.String()
				if err := runCmd("route", "-n", "add", "-host", ipStr, gateway); err != nil {
					if err2 := runCmd("route", "-n", "change", "-host", ipStr, gateway); err2 != nil {
						logFn(fmt.Sprintf("Warning: failed to add bypass route for %s via %s: %v", canon, gateway, err))
						return
					}
				}
			} else {
				if err := runCmd("route", "-n", "add", "-net", canon, gateway); err != nil {
					if err2 := runCmd("route", "-n", "change", "-net", canon, gateway); err2 != nil {
						logFn(fmt.Sprintf("Warning: failed to add bypass route for %s via %s: %v", canon, gateway, err))
						return
					}
				}
			}
			added[canon] = true
			state.BypassIPs = append(state.BypassIPs, canon)
			logFn(fmt.Sprintf("Added bypass route: %s via %s (%s)", canon, gateway, physIface))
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

	// 3. Install TUN routes. Either capture all IPv4 via split-default routes, or route
	//    only the explicitly configured destination CIDRs (split / rules-only mode).
	v4Routes, v6Routes, globalV4, globalV6 := cfg.TunnelRoutes()
	if globalV4 {
		// 0.0.0.0/1 + 128.0.0.0/1 override 0.0.0.0/0 cleanly while preserving
		// 127.0.0.0/8 and directly connected LAN subnets.
		if err := addDarwinNetRoute("0.0.0.0/1", tunName); err != nil {
			return rollback(fmt.Errorf("add route 0.0.0.0/1 failed: %w", err))
		}
		if err := addDarwinNetRoute("128.0.0.0/1", tunName); err != nil {
			return rollback(fmt.Errorf("add route 128.0.0.0/1 failed: %w", err))
		}
		state.GlobalV4 = true
		logFn(fmt.Sprintf("Installed global IPv4 routes (0.0.0.0/1, 128.0.0.0/1) -> %s", tunName))
	} else {
		for _, cidr := range v4Routes {
			if err := addDarwinNetRoute(cidr, tunName); err != nil {
				return rollback(fmt.Errorf("add route %s failed: %w", cidr, err))
			}
			state.AppliedRoutes = append(state.AppliedRoutes, cidr)
		}
		if len(v4Routes) > 0 {
			logFn(fmt.Sprintf("Installed %d split IPv4 route(s) -> %s", len(v4Routes), tunName))
		}
	}

	// 4. Optional IPv6 capture (global split-default or explicit IPv6 routes).
	if cfg.EnableIPv6 {
		if err := runCmd("ifconfig", tunName, "inet6", "fdfe:dcba:9876::1", "prefixlen", "64", "up"); err != nil {
			logFn(fmt.Sprintf("Warning: failed to configure IPv6 on %s: %v", tunName, err))
		} else {
			state.IPv6Enabled = true
			if globalV6 {
				_ = runCmd("route", "-n", "delete", "-inet6", "::/1")
				_ = runCmd("route", "-n", "delete", "-inet6", "8000::/1")
				if err := runCmd("route", "-n", "add", "-inet6", "::/1", "-interface", tunName); err == nil {
					if err2 := runCmd("route", "-n", "add", "-inet6", "8000::/1", "-interface", tunName); err2 == nil {
						state.GlobalV6 = true
						logFn(fmt.Sprintf("Installed global IPv6 routes (::/1, 8000::/1) -> %s", tunName))
					}
				}
			} else {
				for _, cidr := range v6Routes {
					if err := runCmd("route", "-n", "add", "-inet6", cidr, "-interface", tunName); err != nil {
						logFn(fmt.Sprintf("Warning: failed to add IPv6 route %s: %v", cidr, err))
						continue
					}
					state.AppliedRoutes = append(state.AppliedRoutes, cidr)
				}
			}
		}
	}

	// 5. Configure DNS on the physical network service.
	dnsList := sanitizeDNS(cfg.DNS)
	if len(dnsList) > 0 {
		if svc, err := findDarwinNetworkService(physIface); err == nil && svc != "" {
			origDNS, err := getDarwinDNS(svc)
			if err == nil {
				state.DarwinService = svc
				state.DarwinOriginalDNS = origDNS
				args := append([]string{"-setdnsservers", svc}, dnsList...)
				if err := runCmd("networksetup", args...); err != nil {
					logFn(fmt.Sprintf("Warning: failed to set DNS on %q: %v", svc, err))
				} else {
					state.DarwinDNSModified = true
					state.AppliedDNS = dnsList
					flushDarwinDNS()
					logFn(fmt.Sprintf("Configured DNS on %q: %s", svc, strings.Join(dnsList, ", ")))
				}
			}
		} else {
			logFn(fmt.Sprintf("Note: could not map %s to a macOS Network Service; leaving system DNS unchanged", physIface))
		}
	}

	return state, nil
}

func restoreTUNAndRoutes(state *RouteState, logFn func(string)) {
	if state == nil {
		return
	}
	if state.TunName != "" {
		if state.GlobalV4 {
			_ = runCmd("route", "-n", "delete", "-net", "0.0.0.0/1", "-interface", state.TunName)
			_ = runCmd("route", "-n", "delete", "-net", "128.0.0.0/1", "-interface", state.TunName)
		}
		if state.GlobalV6 {
			_ = runCmd("route", "-n", "delete", "-inet6", "::/1", "-interface", state.TunName)
			_ = runCmd("route", "-n", "delete", "-inet6", "8000::/1", "-interface", state.TunName)
		}
		for _, cidr := range state.AppliedRoutes {
			if strings.Contains(cidr, ":") {
				_ = runCmd("route", "-n", "delete", "-inet6", cidr, "-interface", state.TunName)
			} else {
				_ = runCmd("route", "-n", "delete", "-net", cidr, "-interface", state.TunName)
			}
		}
	}
	for _, entry := range state.BypassIPs {
		kind := "-host"
		target := entry
		if strings.HasSuffix(entry, "/32") {
			target = strings.TrimSuffix(entry, "/32")
		} else if strings.Contains(entry, "/") {
			kind = "-net"
		}
		if state.DefaultGateway != "" {
			_ = runCmd("route", "-n", "delete", kind, target, state.DefaultGateway)
		} else {
			_ = runCmd("route", "-n", "delete", kind, target)
		}
	}
	if state.DarwinDNSModified && state.DarwinService != "" {
		var args []string
		if len(state.DarwinOriginalDNS) == 0 {
			args = []string{"-setdnsservers", state.DarwinService, "empty"}
		} else {
			args = append([]string{"-setdnsservers", state.DarwinService}, state.DarwinOriginalDNS...)
		}
		if err := runCmd("networksetup", args...); err != nil {
			logFn(fmt.Sprintf("Warning: failed to restore DNS on %q: %v", state.DarwinService, err))
		} else {
			flushDarwinDNS()
			logFn(fmt.Sprintf("Restored original DNS on %q", state.DarwinService))
		}
		state.DarwinDNSModified = false
	}
	logFn("Restored macOS routing table")
}

func addDarwinNetRoute(cidr, tunName string) error {
	_ = runCmd("route", "-n", "delete", "-net", cidr)
	return runCmd("route", "-n", "add", "-net", cidr, "-interface", tunName)
}

var darwinServiceLineRe = regexp.MustCompile(`^\(\d+\)\s+(.+)$`)

func findDarwinNetworkService(device string) (string, error) {
	out, err := exec.Command("networksetup", "-listnetworkserviceorder").CombinedOutput()
	if err == nil {
		var currentSvc string
		needle := "Device: " + device + ")"
		for _, line := range strings.Split(string(out), "\n") {
			trimmed := strings.TrimSpace(line)
			if m := darwinServiceLineRe.FindStringSubmatch(trimmed); len(m) == 2 {
				currentSvc = strings.TrimSpace(m[1])
				continue
			}
			if currentSvc != "" && strings.Contains(trimmed, needle) {
				return currentSvc, nil
			}
		}
	}

	// Fallback: -listallhardwareports
	out, err = exec.Command("networksetup", "-listallhardwareports").CombinedOutput()
	if err != nil {
		return "", err
	}
	var hwPort string
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Hardware Port:") {
			hwPort = strings.TrimSpace(strings.TrimPrefix(trimmed, "Hardware Port:"))
		} else if strings.HasPrefix(trimmed, "Device:") {
			dev := strings.TrimSpace(strings.TrimPrefix(trimmed, "Device:"))
			if dev == device && hwPort != "" {
				return hwPort, nil
			}
		}
	}
	return "", fmt.Errorf("no macOS network service found for %s", device)
}

func getDarwinDNS(service string) ([]string, error) {
	out, err := exec.Command("networksetup", "-getdnsservers", service).CombinedOutput()
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(string(out))
	if text == "" || strings.Contains(text, "There aren't any DNS Servers") {
		return nil, nil
	}
	var servers []string
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if ip := net.ParseIP(s); ip != nil {
			servers = append(servers, ip.String())
		}
	}
	return servers, nil
}

func flushDarwinDNS() {
	_ = exec.Command("dscacheutil", "-flushcache").Run()
	_ = exec.Command("killall", "-HUP", "mDNSResponder").Run()
}

func runCmd(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
