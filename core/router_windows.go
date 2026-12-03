//go:build windows

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modIPHlpAPI      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetBestRoute = modIPHlpAPI.NewProc("GetBestRoute")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

func defaultTunName() string {
	return "Tun2Socks"
}

func preflightPlatformChecks() error {
	// Wintun requires wintun.dll next to the executable or in system search path.
	if exe, err := os.Executable(); err == nil {
		dllPath := filepath.Join(filepath.Dir(exe), "wintun.dll")
		if _, err := os.Stat(dllPath); err == nil {
			return nil
		}
	}
	if _, err := exec.LookPath("wintun.dll"); err == nil {
		return nil
	}
	if sysDir, err := windows.GetSystemDirectory(); err == nil {
		if _, err := os.Stat(filepath.Join(sysDir, "wintun.dll")); err == nil {
			return nil
		}
	}
	return errors.New("wintun.dll not found next to tun2socks-core.exe or in System32; run `npm run fetch:wintun` or download wintun.dll from https://www.wintun.net/")
}

func detectDefaultRoute() (string, int, string, error) {
	// 8.8.8.8 in network byte order (all bytes identical: 0x08080808).
	const destAddr = 0x08080808
	var row mibIPForwardRow
	r1, _, _ := procGetBestRoute.Call(
		uintptr(destAddr),
		0,
		uintptr(unsafe.Pointer(&row)),
	)
	if r1 != 0 {
		return "", 0, "", fmt.Errorf("GetBestRoute failed with error code %d (is network connected?)", r1)
	}

	ifIndex := int(row.ForwardIfIndex)
	iface, err := net.InterfaceByIndex(ifIndex)
	if err != nil {
		return "", 0, "", fmt.Errorf("interface index %d lookup failed: %w", ifIndex, err)
	}

	gw := net.IPv4(
		byte(row.ForwardNextHop),
		byte(row.ForwardNextHop>>8),
		byte(row.ForwardNextHop>>16),
		byte(row.ForwardNextHop>>24),
	)
	gwStr := ""
	if !gw.Equal(net.IPv4zero) {
		gwStr = gw.String()
	}
	return iface.Name, iface.Index, gwStr, nil
}

func waitForWindowsInterface(name string, timeout time.Duration) (*net.Interface, error) {
	deadline := time.Now().Add(timeout)
	for {
		iface, err := net.InterfaceByName(name)
		if err == nil && iface != nil {
			return iface, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for Wintun adapter %q to register: %w", name, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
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
	tunIf, err := waitForWindowsInterface(tunName, 4*time.Second)
	if err != nil {
		return nil, err
	}

	state := &RouteState{
		TunName:        tunName,
		TunIndex:       tunIf.Index,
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

	tunIdxStr := strconv.Itoa(tunIf.Index)
	physIdxStr := strconv.Itoa(physIndex)

	// 1. Configure static IPv4 address, MTU, and low metric on Wintun adapter.
	if err := runCmd("netsh", "interface", "ipv4", "set", "address",
		"name="+tunIdxStr, "source=static", "address="+cfg.TunIP, "mask=255.255.255.0", "store=active"); err != nil {
		return nil, fmt.Errorf("set Wintun IPv4 address failed: %w", err)
	}
	_ = runCmd("netsh", "interface", "ipv4", "set", "subinterface", tunIdxStr, "mtu="+strconv.Itoa(cfg.MTU), "store=active")
	_ = runCmd("netsh", "interface", "ipv4", "set", "interface", "interface="+tunIdxStr, "metric=1", "store=active")
	logFn(fmt.Sprintf("Configured %s (ifIndex=%d, IP=%s/24, MTU=%d)", tunName, tunIf.Index, cfg.TunIP, cfg.MTU))

	// 2. Configure DNS on the Wintun adapter.
	dnsList := sanitizeDNS(cfg.DNS)
	if len(dnsList) > 0 {
		if err := runCmd("netsh", "interface", "ipv4", "set", "dnsservers",
			"name="+tunIdxStr, "source=static", "address="+dnsList[0], "register=none", "validate=no"); err != nil {
			logFn(fmt.Sprintf("Warning: failed to set primary DNS %s on %s: %v", dnsList[0], tunName, err))
		} else {
			for i := 1; i < len(dnsList); i++ {
				_ = runCmd("netsh", "interface", "ipv4", "add", "dnsservers",
					"name="+tunIdxStr, "address="+dnsList[i], "index="+strconv.Itoa(i+1), "validate=no")
			}
			state.AppliedDNS = dnsList
			logFn(fmt.Sprintf("Configured DNS on %s: %s", tunName, strings.Join(dnsList, ", ")))
		}
	}

	// 3. Add bypass route(s) for the SOCKS5 server IP and explicit bypass CIDRs.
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
			_ = runCmd("netsh", "interface", "ipv4", "delete", "route", canon, "interface="+physIdxStr, "store=active")
			if err := runCmd("netsh", "interface", "ipv4", "add", "route",
				canon, "interface="+physIdxStr, "nexthop="+gateway, "metric=1", "store=active"); err != nil {
				logFn(fmt.Sprintf("Warning: failed to add bypass route for %s: %v", canon, err))
				return
			}
			added[canon] = true
			state.BypassIPs = append(state.BypassIPs, canon)
			logFn(fmt.Sprintf("Added bypass route: %s via %s (ifIndex=%d)", canon, gateway, physIndex))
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

	// 4. Install TUN routes: global split-default, or only explicit destination CIDRs.
	v4Routes, v6Routes, globalV4, globalV6 := cfg.TunnelRoutes()
	if globalV4 {
		_ = runCmd("netsh", "interface", "ipv4", "delete", "route", "0.0.0.0/1", "interface="+tunIdxStr, "store=active")
		_ = runCmd("netsh", "interface", "ipv4", "delete", "route", "128.0.0.0/1", "interface="+tunIdxStr, "store=active")

		if err := runCmd("netsh", "interface", "ipv4", "add", "route",
			"0.0.0.0/1", "interface="+tunIdxStr, "nexthop="+cfg.TunIP, "metric=1", "store=active"); err != nil {
			return rollback(fmt.Errorf("add route 0.0.0.0/1 failed: %w", err))
		}
		if err := runCmd("netsh", "interface", "ipv4", "add", "route",
			"128.0.0.0/1", "interface="+tunIdxStr, "nexthop="+cfg.TunIP, "metric=1", "store=active"); err != nil {
			return rollback(fmt.Errorf("add route 128.0.0.0/1 failed: %w", err))
		}
		state.GlobalV4 = true
		logFn(fmt.Sprintf("Installed global IPv4 routes (0.0.0.0/1, 128.0.0.0/1) -> %s", tunName))
	} else {
		for _, cidr := range v4Routes {
			_ = runCmd("netsh", "interface", "ipv4", "delete", "route", cidr, "interface="+tunIdxStr, "store=active")
			if err := runCmd("netsh", "interface", "ipv4", "add", "route",
				cidr, "interface="+tunIdxStr, "nexthop="+cfg.TunIP, "metric=1", "store=active"); err != nil {
				logFn(fmt.Sprintf("Warning: failed to add route %s: %v", cidr, err))
				continue
			}
			state.AppliedRoutes = append(state.AppliedRoutes, cidr)
		}
		if len(v4Routes) > 0 {
			logFn(fmt.Sprintf("Installed %d split IPv4 route(s) -> %s", len(v4Routes), tunName))
		}
	}

	// 5. Optional IPv6 capture (global split-default or explicit IPv6 routes).
	if cfg.EnableIPv6 {
		if err := runCmd("netsh", "interface", "ipv6", "set", "address",
			"interface="+tunIdxStr, "address=fdfe:dcba:9876::1/64", "store=active"); err != nil {
			logFn(fmt.Sprintf("Warning: failed to configure IPv6 on %s: %v", tunName, err))
		} else {
			state.IPv6Enabled = true
			if globalV6 {
				_ = runCmd("netsh", "interface", "ipv6", "delete", "route", "::/1", "interface="+tunIdxStr, "store=active")
				_ = runCmd("netsh", "interface", "ipv6", "delete", "route", "8000::/1", "interface="+tunIdxStr, "store=active")
				if err := runCmd("netsh", "interface", "ipv6", "add", "route", "::/1", "interface="+tunIdxStr, "metric=1", "store=active"); err == nil {
					if err2 := runCmd("netsh", "interface", "ipv6", "add", "route", "8000::/1", "interface="+tunIdxStr, "metric=1", "store=active"); err2 == nil {
						state.GlobalV6 = true
						logFn(fmt.Sprintf("Installed global IPv6 routes (::/1, 8000::/1) -> %s", tunName))
					}
				}
			} else {
				for _, cidr := range v6Routes {
					if err := runCmd("netsh", "interface", "ipv6", "add", "route", cidr, "interface="+tunIdxStr, "metric=1", "store=active"); err != nil {
						logFn(fmt.Sprintf("Warning: failed to add IPv6 route %s: %v", cidr, err))
						continue
					}
					state.AppliedRoutes = append(state.AppliedRoutes, cidr)
				}
			}
		}
	}

	_ = runCmd("ipconfig", "/flushdns")
	return state, nil
}

func restoreTUNAndRoutes(state *RouteState, logFn func(string)) {
	if state == nil {
		return
	}
	if state.TunIndex > 0 {
		tunIdxStr := strconv.Itoa(state.TunIndex)
		if state.GlobalV4 {
			_ = runCmd("netsh", "interface", "ipv4", "delete", "route", "0.0.0.0/1", "interface="+tunIdxStr, "store=active")
			_ = runCmd("netsh", "interface", "ipv4", "delete", "route", "128.0.0.0/1", "interface="+tunIdxStr, "store=active")
		}
		if state.GlobalV6 {
			_ = runCmd("netsh", "interface", "ipv6", "delete", "route", "::/1", "interface="+tunIdxStr, "store=active")
			_ = runCmd("netsh", "interface", "ipv6", "delete", "route", "8000::/1", "interface="+tunIdxStr, "store=active")
		}
		for _, cidr := range state.AppliedRoutes {
			if strings.Contains(cidr, ":") {
				_ = runCmd("netsh", "interface", "ipv6", "delete", "route", cidr, "interface="+tunIdxStr, "store=active")
			} else {
				_ = runCmd("netsh", "interface", "ipv4", "delete", "route", cidr, "interface="+tunIdxStr, "store=active")
			}
		}
	}
	if state.PhysicalIndex > 0 {
		physIdxStr := strconv.Itoa(state.PhysicalIndex)
		for _, entry := range state.BypassIPs {
			route := entry
			if !strings.Contains(route, "/") {
				route += "/32"
			}
			_ = runCmd("netsh", "interface", "ipv4", "delete", "route", route, "interface="+physIdxStr, "store=active")
		}
	}
	_ = runCmd("ipconfig", "/flushdns")
	logFn("Restored Windows routing table")
}

func runCmd(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}
