package main

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Config defines runtime parameters for tun2socks-core.
type Config struct {
	Proxy    string   `json:"proxy"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	DNS      []string `json:"dns"`
	MTU      int      `json:"mtu"`

	// Routes is an explicit list of destination CIDRs (IPv4/IPv6) to route into the TUN
	// device. When empty, the engine captures all IPv4 traffic via split-default routes
	// (0.0.0.0/1 + 128.0.0.0/1) and, if EnableIPv6 is set, all IPv6 traffic.
	// When non-empty, only the listed CIDRs are routed into TUN, leaving the host's
	// default route untouched (split / rules-only mode).
	Routes []string `json:"routes,omitempty"`
	// Bypass is a list of destination CIDRs that must always leave via the physical
	// uplink (e.g. the SOCKS5 server's own network). They are installed before any
	// TUN route so tunnel transport traffic can never loop back into TUN.
	Bypass []string `json:"bypass,omitempty"`

	TunName      string `json:"tun_name,omitempty"`
	TunIP        string `json:"tun_ip,omitempty"`
	TunPeer      string `json:"tun_peer,omitempty"`
	EnableIPv6   bool   `json:"enable_ipv6"`
	LogLevel     string `json:"log_level,omitempty"`
	ControlAddr  string `json:"control_addr,omitempty"`
	ControlToken string `json:"control_token,omitempty"`
	ParentPID    int    `json:"parent_pid,omitempty"`
}

func (c *Config) applyDefaults() {
	if c.MTU <= 0 || c.MTU > 65535 {
		c.MTU = 1500
	}
	if c.TunIP == "" {
		c.TunIP = "198.18.0.1"
	}
	if c.TunPeer == "" {
		c.TunPeer = "198.18.0.2"
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
}

// ParsedProxy holds normalized and resolved SOCKS5 target information.
type ParsedProxy struct {
	RawURL      string
	DisplayAddr string
	Host        string
	Port        int
	DialAddr    string
	ResolvedIP  net.IP
	ResolvedIPs []net.IP
	Username    string
	Password    string
}

// ParseProxyAddress normalizes user input like "192.168.43.1:7890" or
// "socks5://user:pass@proxy.local:1080" and resolves its IP addresses before
// system routes are modified.
func ParseProxyAddress(raw, overrideUser, overridePass string) (*ParsedProxy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("SOCKS5 proxy address is empty")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "socks5://" + trimmed
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}

	scheme := strings.ToLower(u.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("unsupported proxy scheme %q (expected socks5)", u.Scheme)
	}

	host := u.Hostname()
	portStr := u.Port()
	if host == "" {
		return nil, errors.New("proxy host is empty")
	}
	if portStr == "" {
		return nil, errors.New("proxy port is required (e.g. 192.168.1.1:1080)")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid proxy port: %s", portStr)
	}

	user := overrideUser
	pass := overridePass
	if u.User != nil {
		if user == "" {
			user = u.User.Username()
		}
		if p, ok := u.User.Password(); ok && pass == "" {
			pass = p
		}
	}

	var ips []net.IP
	if parsedIP := net.ParseIP(host); parsedIP != nil {
		ips = []net.IP{parsedIP}
	} else {
		resolved, err := net.LookupIP(host)
		if err != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("failed to resolve proxy host %q: %w", host, err)
		}
		ips = resolved
	}

	// Prefer IPv4 when resolving dual-stack hostnames so IPv4 bypass routes work reliably.
	chosen := ips[0]
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			chosen = v4
			break
		}
	}

	return &ParsedProxy{
		RawURL:      trimmed,
		DisplayAddr: net.JoinHostPort(host, portStr),
		Host:        host,
		Port:        port,
		DialAddr:    net.JoinHostPort(chosen.String(), portStr),
		ResolvedIP:  chosen,
		ResolvedIPs: ips,
		Username:    user,
		Password:    pass,
	}, nil
}

// RouteState tracks every OS route/DNS mutation made during startup so
// disconnect can restore the host cleanly.
type RouteState struct {
	TunName        string
	TunIndex       int
	TunIP          string
	TunPeer        string
	PhysicalIface  string
	PhysicalIndex  int
	DefaultGateway string
	BypassIPs      []string
	IPv6Enabled    bool
	AppliedDNS     []string

	// AppliedRoutes records the destination CIDRs installed into the TUN device
	// (empty when global split-default routes were used).
	AppliedRoutes []string
	// GlobalV4 / GlobalV6 record that split-default (0.0.0.0/1+128.0.0.0/1 or
	// ::/1+8000::/1) catch-all routes were installed.
	GlobalV4 bool
	GlobalV6 bool

	// macOS specific DNS restoration fields
	DarwinService     string
	DarwinOriginalDNS []string
	DarwinDNSModified bool
}

// TunnelRoutes returns the destination CIDRs that should be routed into TUN and
// whether catch-all (split-default) routes must be installed instead.
// When cfg.Routes is empty the engine captures all IPv4 (and optionally IPv6)
// traffic; otherwise only the explicit CIDRs (plus any configured non-local DNS
// servers so the configured resolvers remain reachable) are routed (split mode).
func (c *Config) TunnelRoutes() (v4 []string, v6 []string, globalV4 bool, globalV6 bool) {
	set := ParseCIDRSet(c.Routes)
	if len(set.V4) == 0 && len(set.V6) == 0 {
		return nil, nil, true, c.EnableIPv6
	}
	if len(c.DNS) > 0 {
		seenV4 := make(map[string]struct{}, len(set.V4))
		for _, r := range set.V4 {
			seenV4[r] = struct{}{}
		}
		seenV6 := make(map[string]struct{}, len(set.V6))
		for _, r := range set.V6 {
			seenV6[r] = struct{}{}
		}
		for _, ns := range sanitizeDNS(c.DNS) {
			ip := net.ParseIP(ns)
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				cidr := ip4.String() + "/32"
				if _, ok := seenV4[cidr]; !ok {
					seenV4[cidr] = struct{}{}
					set.V4 = append(set.V4, cidr)
				}
			} else if c.EnableIPv6 {
				cidr := ip.String() + "/128"
				if _, ok := seenV6[cidr]; !ok {
					seenV6[cidr] = struct{}{}
					set.V6 = append(set.V6, cidr)
				}
			}
		}
	}
	return set.V4, set.V6, false, false
}

// BypassCIDRs returns normalized bypass prefixes that must stay on the physical uplink.
func (c *Config) BypassCIDRs() CIDRSet {
	return ParseCIDRSet(c.Bypass)
}

// IsSplitMode reports whether only explicit routes are captured (rules-only mode).
func (c *Config) IsSplitMode() bool {
	set := ParseCIDRSet(c.Routes)
	return len(set.V4) > 0 || len(set.V6) > 0
}

// isIPOnLocalSubnet returns true when ip belongs to a directly connected
// non-loopback subnet on any local network interface.
func isIPOnLocalSubnet(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			// Ignore /32 point-to-point or /0 catch-all masks.
			ones, bits := ipNet.Mask.Size()
			if ones == 0 || ones == bits {
				continue
			}
			if ipNet.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// sanitizeDNS validates user-provided DNS IPs and removes blanks/duplicates.
func sanitizeDNS(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, item := range list {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		ip := net.ParseIP(s)
		if ip == nil {
			continue
		}
		canon := ip.String()
		if _, exists := seen[canon]; exists {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out
}

// CIDRSet holds normalized, deduplicated IPv4 and IPv6 destination CIDRs.
type CIDRSet struct {
	V4 []string
	V6 []string
}

// ParseCIDRSet normalizes a list of bare IPs or CIDRs into canonical IPv4/IPv6 prefixes.
func ParseCIDRSet(list []string) CIDRSet {
	var set CIDRSet
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var cidr string
		var isV6 bool
		if strings.Contains(s, "/") {
			ip, ipNet, err := net.ParseCIDR(s)
			if err != nil {
				continue
			}
			cidr = ipNet.String()
			isV6 = ip.To4() == nil
		} else {
			ip := net.ParseIP(s)
			if ip == nil {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				cidr = v4.String() + "/32"
			} else {
				cidr = ip.String() + "/128"
				isV6 = true
			}
		}
		if _, dup := seen[cidr]; dup {
			continue
		}
		seen[cidr] = struct{}{}
		if isV6 {
			set.V6 = append(set.V6, cidr)
		} else {
			set.V4 = append(set.V4, cidr)
		}
	}
	return set
}
