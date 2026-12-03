package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/xjasonlyu/tun2socks/v2/core"
	"github.com/xjasonlyu/tun2socks/v2/core/device"
	"github.com/xjasonlyu/tun2socks/v2/core/device/tun"
	"github.com/xjasonlyu/tun2socks/v2/core/option"
	"github.com/xjasonlyu/tun2socks/v2/dialer"
	"github.com/xjasonlyu/tun2socks/v2/engine/mirror"
	tlog "github.com/xjasonlyu/tun2socks/v2/log"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
	"github.com/xjasonlyu/tun2socks/v2/tunnel"
	"github.com/xjasonlyu/tun2socks/v2/tunnel/statistic"
)

// ProxyTestResult describes the result of a SOCKS5 handshake probe.
type ProxyTestResult struct {
	OK         bool   `json:"ok"`
	Proxy      string `json:"proxy"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
	LatencyMS  int64  `json:"latency_ms,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"`
	Error      string `json:"error,omitempty"`
}

// TestSocks5Proxy validates address syntax, resolves DNS, connects via TCP,
// and performs an RFC 1928/1929 SOCKS5 handshake.
func TestSocks5Proxy(raw, user, pass string) *ProxyTestResult {
	res := &ProxyTestResult{Proxy: strings.TrimSpace(raw)}
	parsed, err := ParseProxyAddress(raw, user, pass)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.Proxy = parsed.DisplayAddr
	res.ResolvedIP = parsed.ResolvedIP.String()

	start := time.Now()
	authMethod, err := probeSocks5Handshake(parsed.DialAddr, parsed.Username, parsed.Password, 4*time.Second)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.OK = true
	res.AuthMethod = authMethod
	res.LatencyMS = time.Since(start).Milliseconds()
	return res
}

func probeSocks5Handshake(dialAddr, user, pass string, timeout time.Duration) (string, error) {
	conn, err := net.DialTimeout("tcp", dialAddr, timeout)
	if err != nil {
		return "", fmt.Errorf("cannot connect to SOCKS5 server %s: %w", dialAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var greeting []byte
	if user != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return "", fmt.Errorf("SOCKS5 greeting write failed: %w", err)
	}

	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return "", fmt.Errorf("SOCKS5 greeting reply failed (is %s a SOCKS5 proxy?): %w", dialAddr, err)
	}
	if reply[0] != 0x05 {
		return "", fmt.Errorf("server at %s returned non-SOCKS5 version byte 0x%02x", dialAddr, reply[0])
	}

	switch reply[1] {
	case 0x00:
		return "none", nil
	case 0x02:
		if user == "" {
			return "", errors.New("SOCKS5 server requires username/password authentication")
		}
		if len(user) > 255 || len(pass) > 255 {
			return "", errors.New("SOCKS5 username/password exceeds 255 bytes")
		}
		req := make([]byte, 0, 3+len(user)+len(pass))
		req = append(req, 0x01, byte(len(user)))
		req = append(req, []byte(user)...)
		req = append(req, byte(len(pass)))
		req = append(req, []byte(pass)...)
		if _, err := conn.Write(req); err != nil {
			return "", fmt.Errorf("SOCKS5 auth write failed: %w", err)
		}
		var authReply [2]byte
		if _, err := io.ReadFull(conn, authReply[:]); err != nil {
			return "", fmt.Errorf("SOCKS5 auth reply failed: %w", err)
		}
		if authReply[1] != 0x00 {
			return "", errors.New("SOCKS5 username/password authentication rejected")
		}
		return "userpass", nil
	case 0xff:
		return "", errors.New("SOCKS5 server rejected offered authentication methods")
	default:
		return "", fmt.Errorf("SOCKS5 server selected unsupported auth method 0x%02x", reply[1])
	}
}

// TunnelInfo describes an active tunnel session.
type TunnelInfo struct {
	Proxy          string   `json:"proxy"`
	ResolvedIP     string   `json:"resolved_ip"`
	TunName        string   `json:"tun_name"`
	TunIP          string   `json:"tun_ip"`
	MTU            int      `json:"mtu"`
	PhysicalIface  string   `json:"physical_iface"`
	DefaultGateway string   `json:"default_gateway"`
	DNS            []string `json:"dns"`
	IPv6Enabled    bool     `json:"ipv6_enabled"`
	// Mode is "split" (only explicit Routes are captured) or "global" (all traffic).
	Mode string `json:"mode"`
	// Routes lists the destination CIDRs actually routed into TUN in split mode.
	Routes []string `json:"routes,omitempty"`
	// Bypass lists the CIDRs that were pinned to the physical uplink.
	Bypass []string `json:"bypass,omitempty"`
}

// TunnelRunner manages the tun2socks netstack + TUN + OS routing lifecycle.
type TunnelRunner struct {
	mu         sync.Mutex
	dev        device.Device
	netStack   *stack.Stack
	routeState *RouteState
	info       *TunnelInfo
	stopped    bool
	logFn      func(string)
}

func NewTunnelRunner(logFn func(string)) *TunnelRunner {
	if logFn == nil {
		logFn = func(string) {}
	}
	return &TunnelRunner{logFn: logFn}
}

// Start brings up tun2socks and routes local machine traffic into the SOCKS5 proxy.
func (r *TunnelRunner) Start(cfg *Config) (*TunnelInfo, error) {
	cfg.applyDefaults()

	if err := preflightPlatformChecks(); err != nil {
		return nil, err
	}

	parsed, err := ParseProxyAddress(cfg.Proxy, cfg.Username, cfg.Password)
	if err != nil {
		return nil, err
	}

	if parsed.ResolvedIP.IsLoopback() {
		r.logFn("Warning: SOCKS5 proxy is on loopback (127.0.0.1/::1); ensure the local proxy itself avoids looping back into TUN")
	}

	// Verify SOCKS5 server is reachable BEFORE touching the host's routing table.
	r.logFn(fmt.Sprintf("Checking SOCKS5 proxy %s (%s)...", parsed.DisplayAddr, parsed.DialAddr))
	authMethod, err := probeSocks5Handshake(parsed.DialAddr, parsed.Username, parsed.Password, 4*time.Second)
	if err != nil {
		return nil, err
	}
	r.logFn(fmt.Sprintf("SOCKS5 handshake OK (auth=%s)", authMethod))

	physIface, physIndex, gateway, err := detectDefaultRoute()
	if err != nil {
		return nil, err
	}
	r.logFn(fmt.Sprintf("Detected primary interface: %s (index=%d, gateway=%s)", physIface, physIndex, gateway))

	// Configure tun2socks logger output to forward into our event bus.
	lvl, err := tlog.ParseLevel(cfg.LogLevel)
	if err != nil {
		lvl = tlog.InfoLevel
	}
	tlog.SetLevel(lvl)
	tlog.SetOutput(&lineWriter{emit: r.logFn})

	// Bind tun2socks outbound sockets to the physical NIC so SOCKS5 traffic never loops into TUN.
	dialer.DefaultInterfaceName.Store(physIface)
	dialer.DefaultInterfaceIndex.Store(int32(physIndex))
	tunnel.SetUDPTimeout(60 * time.Second)
	statistic.DefaultManager.ResetStatistic()

	socksProxy, err := proxy.NewSocks5(parsed.DialAddr, parsed.Username, parsed.Password)
	if err != nil {
		return nil, fmt.Errorf("init SOCKS5 proxy failed: %w", err)
	}
	proxy.SetDialer(newSmartSocks5Dialer(socksProxy, r.logFn))

	tunNameReq := cfg.TunName
	if tunNameReq == "" {
		tunNameReq = defaultTunName()
	}

	dev, err := tun.Open(tunNameReq, uint32(cfg.MTU))
	if err != nil {
		return nil, fmt.Errorf("create TUN device %q failed: %w", tunNameReq, err)
	}
	actualTunName := dev.Name()
	r.logFn(fmt.Sprintf("Created TUN device: %s", actualTunName))

	opts := []option.Option{
		option.WithTCPModerateReceiveBuffer(true),
	}
	netStack, err := core.CreateStack(&core.Config{
		LinkEndpoint:     dev,
		TransportHandler: &mirror.Tunnel{},
		Options:          opts,
	})
	if err != nil {
		_ = dev.Close()
		return nil, fmt.Errorf("create gVisor netstack failed: %w", err)
	}

	routeState, err := configureTUNAndRoutes(cfg, actualTunName, physIface, physIndex, gateway, parsed.ResolvedIPs, r.logFn)
	if err != nil {
		_ = dev.Close()
		netStack.Close()
		netStack.Wait()
		return nil, err
	}

	mode := "global"
	if cfg.IsSplitMode() {
		mode = "split"
	}
	info := &TunnelInfo{
		Proxy:          parsed.DisplayAddr,
		ResolvedIP:     parsed.ResolvedIP.String(),
		TunName:        actualTunName,
		TunIP:          cfg.TunIP,
		MTU:            cfg.MTU,
		PhysicalIface:  physIface,
		DefaultGateway: gateway,
		DNS:            routeState.AppliedDNS,
		IPv6Enabled:    routeState.IPv6Enabled,
		Mode:           mode,
		Routes:         append([]string(nil), routeState.AppliedRoutes...),
		Bypass:         append([]string(nil), routeState.BypassIPs...),
	}

	r.mu.Lock()
	r.dev = dev
	r.netStack = netStack
	r.routeState = routeState
	r.info = info
	r.stopped = false
	r.mu.Unlock()

	r.logFn(fmt.Sprintf("tun2socks active: tun://%s <-> socks5://%s", actualTunName, parsed.DisplayAddr))
	return info, nil
}

// Stop restores OS routes/DNS and shuts down the TUN device and netstack.
func (r *TunnelRunner) Stop() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	rs := r.routeState
	dev := r.dev
	ns := r.netStack
	r.routeState = nil
	r.dev = nil
	r.netStack = nil
	r.mu.Unlock()

	if rs != nil {
		restoreTUNAndRoutes(rs, r.logFn)
	}
	if dev != nil {
		_ = dev.Close()
	}
	if ns != nil {
		ns.Close()
		ns.Wait()
	}
	r.logFn("tun2socks engine stopped cleanly")
}

// StatsSnapshot returns live upload/download speeds, totals, and active connections.
type StatsSnapshot struct {
	UpRate      int64 `json:"up_rate"`
	DownRate    int64 `json:"down_rate"`
	UpTotal     int64 `json:"up_total"`
	DownTotal   int64 `json:"down_total"`
	Connections int   `json:"connections"`
}

func ReadStats() StatsSnapshot {
	upRate, downRate := statistic.DefaultManager.Now()
	snap := statistic.DefaultManager.Snapshot()
	return StatsSnapshot{
		UpRate:      upRate,
		DownRate:    downRate,
		UpTotal:     snap.UploadTotal,
		DownTotal:   snap.DownloadTotal,
		Connections: len(snap.Connections),
	}
}

type lineWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	emit func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimSpace(string(data[:idx]))
		w.buf.Next(idx + 1)
		if line != "" && w.emit != nil {
			w.emit(line)
		}
	}
	return len(p), nil
}
