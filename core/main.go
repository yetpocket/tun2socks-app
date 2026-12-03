package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Event struct {
	Event   string         `json:"event"`
	TS      int64          `json:"ts"`
	Message string         `json:"message,omitempty"`
	Info    *TunnelInfo    `json:"info,omitempty"`
	Stats   *StatsSnapshot `json:"stats,omitempty"`
}

type StatusSnapshot struct {
	Status      string        `json:"status"` // starting | connected | error | stopped
	ConnectedAt int64         `json:"connected_at,omitempty"`
	Error       string        `json:"error,omitempty"`
	Info        *TunnelInfo   `json:"info,omitempty"`
	Stats       StatsSnapshot `json:"stats"`
	PID         int           `json:"pid"`
}

type EventBus struct {
	mu           sync.Mutex
	status       StatusSnapshot
	logs         []Event
	subscribers  map[chan Event]struct{}
	emitStdout   bool
	errorFetched chan struct{}
	errorOnce    sync.Once
}

func NewEventBus(emitStdout bool) *EventBus {
	return &EventBus{
		status: StatusSnapshot{
			Status: "starting",
			PID:    os.Getpid(),
		},
		logs:         make([]Event, 0, 128),
		subscribers:  make(map[chan Event]struct{}),
		emitStdout:   emitStdout,
		errorFetched: make(chan struct{}),
	}
}

func (b *EventBus) markFetched() {
	b.errorOnce.Do(func() {
		close(b.errorFetched)
	})
}

func (b *EventBus) Publish(ev Event) {
	if ev.TS == 0 {
		ev.TS = time.Now().UnixMilli()
	}

	b.mu.Lock()
	switch ev.Event {
	case "starting":
		b.status.Status = "starting"
		b.status.Error = ""
	case "connected":
		b.status.Status = "connected"
		b.status.Info = ev.Info
		b.status.ConnectedAt = ev.TS
		b.status.Error = ""
	case "stats":
		if ev.Stats != nil {
			b.status.Stats = *ev.Stats
		}
	case "error":
		b.status.Status = "error"
		b.status.Error = ev.Message
	case "stopped":
		b.status.Status = "stopped"
	case "log":
		b.logs = append(b.logs, ev)
		if len(b.logs) > 200 {
			b.logs = b.logs[len(b.logs)-200:]
		}
	}

	subs := make([]chan Event, 0, len(b.subscribers))
	for ch := range b.subscribers {
		subs = append(subs, ch)
	}
	b.mu.Unlock()

	if b.emitStdout {
		if data, err := json.Marshal(ev); err == nil {
			_, _ = fmt.Fprintln(os.Stdout, string(data))
		}
	}

	for _, ch := range subs {
		select {
		case ch <- ev:
		default:
			// Drop oldest burst if a slow SSE client lags.
		}
	}
}

func (b *EventBus) Log(msg string) {
	clean := strings.TrimSpace(msg)
	if clean == "" {
		return
	}
	b.Publish(Event{Event: "log", Message: clean})
}

func (b *EventBus) Snapshot() (StatusSnapshot, []Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	logsCopy := make([]Event, len(b.logs))
	copy(logsCopy, b.logs)
	return b.status, logsCopy
}

func (b *EventBus) Subscribe() (chan Event, func()) {
	ch := make(chan Event, 64)
	b.mu.Lock()
	b.subscribers[ch] = struct{}{}
	b.mu.Unlock()
	unsub := func() {
		b.mu.Lock()
		delete(b.subscribers, ch)
		b.mu.Unlock()
	}
	return ch, unsub
}

func main() {
	var (
		configPath   string
		deleteConfig bool
		testProxy    string
		proxyFlag    string
		userFlag     string
		passFlag     string
		dnsFlag      string
		mtuFlag      int
		ipv6Flag     bool
		routesFlag   string
		bypassFlag   string
		tunNameFlag  string
		logLevelFlag string
		controlAddr  string
		controlToken string
		parentPID    int
		versionFlag  bool
	)

	flag.StringVar(&configPath, "config", "", "Path to JSON config file")
	flag.BoolVar(&deleteConfig, "delete-config", false, "Delete config file immediately after reading")
	flag.StringVar(&testProxy, "test-proxy", "", "Test SOCKS5 proxy connectivity and print JSON result")
	flag.StringVar(&proxyFlag, "proxy", "", "SOCKS5 proxy address (e.g. 192.168.43.1:7890)")
	flag.StringVar(&userFlag, "user", "", "Optional SOCKS5 username")
	flag.StringVar(&passFlag, "pass", "", "Optional SOCKS5 password")
	flag.StringVar(&dnsFlag, "dns", "8.8.8.8,1.1.1.1", "Comma-separated DNS servers (empty to keep system DNS)")
	flag.IntVar(&mtuFlag, "mtu", 1500, "TUN MTU")
	flag.BoolVar(&ipv6Flag, "ipv6", false, "Capture global IPv6 traffic")
	flag.StringVar(&routesFlag, "routes", "", "Comma-separated destination CIDRs to route into TUN (empty = capture all IPv4)")
	flag.StringVar(&bypassFlag, "bypass", "", "Comma-separated CIDRs that must bypass TUN and use the physical uplink")
	flag.StringVar(&tunNameFlag, "tun", "", "TUN device name override")
	flag.StringVar(&logLevelFlag, "loglevel", "info", "tun2socks log level (debug|info|warning|error|silent)")
	flag.StringVar(&controlAddr, "control-addr", "", "Loopback HTTP control listen address (e.g. 127.0.0.1:49152)")
	flag.StringVar(&controlToken, "control-token", "", "Shared auth token for HTTP control API")
	flag.IntVar(&parentPID, "parent-pid", 0, "Auto-shutdown if parent process exits")
	flag.BoolVar(&versionFlag, "version", false, "Print version")
	flag.Parse()

	if versionFlag {
		fmt.Println("tun2socks-app 1.0.0 (powered by xjasonlyu/tun2socks v2.5.2)")
		return
	}

	if testProxy != "" {
		res := TestSocks5Proxy(testProxy, userFlag, passFlag)
		enc := json.NewEncoder(os.Stdout)
		_ = enc.Encode(res)
		return
	}

	cfg := &Config{
		Proxy:        proxyFlag,
		Username:     userFlag,
		Password:     passFlag,
		MTU:          mtuFlag,
		TunName:      tunNameFlag,
		EnableIPv6:   ipv6Flag,
		LogLevel:     logLevelFlag,
		ControlAddr:  controlAddr,
		ControlToken: controlToken,
		ParentPID:    parentPID,
	}
	if strings.TrimSpace(dnsFlag) != "" {
		cfg.DNS = strings.Split(dnsFlag, ",")
	}
	if strings.TrimSpace(routesFlag) != "" {
		cfg.Routes = splitCSV(routesFlag)
	}
	if strings.TrimSpace(bypassFlag) != "" {
		cfg.Bypass = splitCSV(bypassFlag)
	}

	if configPath != "" {
		raw, err := os.ReadFile(configPath)
		if deleteConfig {
			_ = os.Remove(configPath)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: read config file: %v\n", err)
			os.Exit(1)
		}
		var fileCfg Config
		if err := json.Unmarshal(raw, &fileCfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: parse config file: %v\n", err)
			os.Exit(1)
		}
		cfg = &fileCfg
	}
	cfg.applyDefaults()

	bus := NewEventBus(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var httpSrv *http.Server
	if cfg.ControlAddr != "" {
		srv, err := startControlServer(cfg.ControlAddr, cfg.ControlToken, bus, cancel)
		if err != nil {
			bus.Publish(Event{Event: "error", Message: fmt.Sprintf("control server bind failed: %v", err)})
			os.Exit(1)
		}
		httpSrv = srv
		defer func() {
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer shutCancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
	}

	bus.Publish(Event{Event: "starting"})

	runner := NewTunnelRunner(bus.Log)
	info, err := runner.Start(cfg)
	if err != nil {
		bus.Log("Startup failed: " + err.Error())
		bus.Publish(Event{Event: "error", Message: err.Error()})
		// Give an elevated parent Electron client a brief window to read the error via HTTP/SSE.
		if httpSrv != nil {
			select {
			case <-bus.errorFetched:
				time.Sleep(400 * time.Millisecond)
			case <-time.After(4 * time.Second):
			}
		}
		os.Exit(1)
	}

	bus.Publish(Event{Event: "connected", Info: info})

	// Signal handler for clean route/DNS teardown.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		select {
		case sig := <-sigCh:
			bus.Log(fmt.Sprintf("Received signal %s, shutting down...", sig))
			cancel()
		case <-ctx.Done():
		}
	}()

	// Parent PID watchdog: guarantees routes/DNS are restored even if Electron crashes.
	if cfg.ParentPID > 0 {
		go func() {
			ticker := time.NewTicker(1500 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if !isProcessAlive(cfg.ParentPID) {
						bus.Log(fmt.Sprintf("Parent process %d exited unexpectedly; restoring routes and stopping", cfg.ParentPID))
						cancel()
						return
					}
				}
			}
		}()
	}

	// Periodic traffic stats emitter.
	statsTicker := time.NewTicker(1 * time.Second)
	defer statsTicker.Stop()

loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-statsTicker.C:
			st := ReadStats()
			bus.Publish(Event{Event: "stats", Stats: &st})
		}
	}

	runner.Stop()
	bus.Publish(Event{Event: "stopped"})
	time.Sleep(150 * time.Millisecond)
}

// splitCSV splits a comma/whitespace separated list, trimming blanks.
func splitCSV(raw string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func startControlServer(listenAddr, token string, bus *EventBus, stopFn context.CancelFunc) (*http.Server, error) {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid control address %q: %w", listenAddr, err)
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return nil, fmt.Errorf("control server must bind to loopback only, got %q", host)
	}

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}

	authorized := func(r *http.Request) bool {
		if token == "" {
			return true
		}
		got := r.Header.Get("X-Control-Token")
		if got == "" {
			got = r.URL.Query().Get("token")
		}
		return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		snap, _ := bus.Snapshot()
		if snap.Status == "error" {
			bus.markFetched()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})

	mux.HandleFunc("/events", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "streaming unsupported", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		writeEv := func(ev Event) bool {
			data, err := json.Marshal(ev)
			if err != nil {
				return true
			}
			if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
				return false
			}
			flusher.Flush()
			return true
		}

		ch, unsub := bus.Subscribe()
		defer unsub()

		// Replay buffered logs and current status immediately so newly connected clients catch up.
		snap, logs := bus.Snapshot()
		for _, logEv := range logs {
			if !writeEv(logEv) {
				return
			}
		}
		switch snap.Status {
		case "connected":
			if !writeEv(Event{Event: "connected", TS: snap.ConnectedAt, Info: snap.Info}) {
				return
			}
		case "error":
			bus.markFetched()
			_ = writeEv(Event{Event: "error", Message: snap.Error})
			return
		case "stopped":
			_ = writeEv(Event{Event: "stopped"})
			return
		default:
			if !writeEv(Event{Event: "starting"}) {
				return
			}
		}

		for {
			select {
			case <-r.Context().Done():
				return
			case ev := <-ch:
				if !writeEv(ev) {
					return
				}
				if ev.Event == "error" {
					bus.markFetched()
					return
				}
				if ev.Event == "stopped" {
					return
				}
			}
		}
	})

	mux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"stopping":true}`))
		go stopFn()
	})

	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	return srv, nil
}
