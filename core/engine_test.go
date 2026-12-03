package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
)

func TestTunnelRoutesAndBypass(t *testing.T) {
	// Empty Routes => global mode (capture all IPv4, optional IPv6).
	g := &Config{}
	v4, v6, globalV4, globalV6 := g.TunnelRoutes()
	if !globalV4 || globalV6 || len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("empty routes: want globalV4 only, got v4=%v v6=%v g4=%v g6=%v", v4, v6, globalV4, globalV6)
	}
	if g.IsSplitMode() {
		t.Fatalf("empty routes should not be split mode")
	}

	// Empty Routes + EnableIPv6 => global IPv4 & IPv6.
	g6 := &Config{EnableIPv6: true}
	_, _, g4, gg6 := g6.TunnelRoutes()
	if !g4 || !gg6 {
		t.Fatalf("enable_ipv6 global: want both global, got g4=%v g6=%v", g4, gg6)
	}

	// Explicit Routes => split mode, dedup + normalize + auto-include DNS /32.
	split := &Config{
		Routes: []string{"10.0.0.0/8", "10.0.0.0/8", "192.168.1.5", "fd00::/8"},
		Bypass: []string{"1.2.3.4", "1.2.3.4/32", "192.168.10.0/24"},
		DNS:    []string{"10.99.0.53", "127.0.0.1"},
	}
	v4, v6, globalV4, globalV6 = split.TunnelRoutes()
	if globalV4 || globalV6 {
		t.Fatalf("split mode must not use global routes")
	}
	if len(v4) != 3 || v4[0] != "10.0.0.0/8" || v4[1] != "192.168.1.5/32" || v4[2] != "10.99.0.53/32" {
		t.Fatalf("unexpected split v4 routes: %v", v4)
	}
	if len(v6) != 1 || v6[0] != "fd00::/8" {
		t.Fatalf("unexpected split v6 routes: %v", v6)
	}
	if !split.IsSplitMode() {
		t.Fatalf("explicit routes should be split mode")
	}
	bypass := split.BypassCIDRs()
	if len(bypass.V4) != 2 || bypass.V4[0] != "1.2.3.4/32" || bypass.V4[1] != "192.168.10.0/24" {
		t.Fatalf("unexpected bypass set: %+v", bypass)
	}
}

func TestParseProxyAddress(t *testing.T) {
	p, err := ParseProxyAddress("192.168.43.1:7890", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p.DialAddr != "192.168.43.1:7890" || p.Port != 7890 || p.Host != "192.168.43.1" {
		t.Fatalf("unexpected parsed proxy: %+v", p)
	}

	p2, err := ParseProxyAddress("socks5://alice:secret@127.0.0.1:1080", "", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if p2.Username != "alice" || p2.Password != "secret" || p2.DisplayAddr != "127.0.0.1:1080" {
		t.Fatalf("unexpected auth parsed proxy: %+v", p2)
	}

	p3, err := ParseProxyAddress("[::1]:1080", "bob", "pw")
	if err != nil {
		t.Fatalf("unexpected ipv6 error: %v", err)
	}
	if p3.DialAddr != "[::1]:1080" || p3.Username != "bob" || p3.Password != "pw" {
		t.Fatalf("unexpected ipv6 parsed proxy: %+v", p3)
	}

	for _, bad := range []string{"", "http://127.0.0.1:8080", "127.0.0.1", "127.0.0.1:99999"} {
		if _, err := ParseProxyAddress(bad, "", ""); err == nil {
			t.Fatalf("expected error for %q, got nil", bad)
		}
	}
}

func startMockSocks5(t *testing.T, requireUser, requirePass string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if requireUser == "" {
					_, _ = conn.Write([]byte{0x05, 0x00})
					return
				}
				// Require username/password auth (0x02)
				hasUserPass := false
				for _, m := range methods {
					if m == 0x02 {
						hasUserPass = true
					}
				}
				if !hasUserPass {
					_, _ = conn.Write([]byte{0x05, 0xff})
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x02})

				var verLen [2]byte
				if _, err := io.ReadFull(conn, verLen[:]); err != nil {
					return
				}
				u := make([]byte, verLen[1])
				if _, err := io.ReadFull(conn, u); err != nil {
					return
				}
				var pLen [1]byte
				if _, err := io.ReadFull(conn, pLen[:]); err != nil {
					return
				}
				p := make([]byte, pLen[0])
				if _, err := io.ReadFull(conn, p); err != nil {
					return
				}
				if string(u) == requireUser && string(p) == requirePass {
					_, _ = conn.Write([]byte{0x01, 0x00})
				} else {
					_, _ = conn.Write([]byte{0x01, 0x01})
				}
			}(c)
		}
	}()
	return ln.Addr().String()
}

func TestSocks5HandshakeProbe(t *testing.T) {
	addr := startMockSocks5(t, "", "")
	res := TestSocks5Proxy(addr, "", "")
	if !res.OK || res.AuthMethod != "none" {
		t.Fatalf("expected ok no-auth probe, got %+v", res)
	}

	authAddr := startMockSocks5(t, "admin", "pass123")
	resFail := TestSocks5Proxy(authAddr, "", "")
	if resFail.OK {
		t.Fatalf("expected auth failure without creds, got %+v", resFail)
	}
	resBad := TestSocks5Proxy(authAddr, "admin", "wrong")
	if resBad.OK {
		t.Fatalf("expected auth rejection for wrong password, got %+v", resBad)
	}
	resOK := TestSocks5Proxy(authAddr, "admin", "pass123")
	if !resOK.OK || resOK.AuthMethod != "userpass" {
		t.Fatalf("expected ok userpass probe, got %+v", resOK)
	}
}

type mockTCPDialer struct {
	handler func(net.Conn)
}

func (m *mockTCPDialer) DialContext(_ context.Context, _ *M.Metadata) (net.Conn, error) {
	c1, c2 := net.Pipe()
	go func() {
		defer c2.Close()
		m.handler(c2)
	}()
	return c1, nil
}

func (m *mockTCPDialer) DialUDP(_ *M.Metadata) (net.PacketConn, error) {
	return nil, io.EOF
}

func TestDNSOverTCPPacketConn(t *testing.T) {
	wantReply := []byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01}
	dialer := &mockTCPDialer{
		handler: func(c net.Conn) {
			var lb [2]byte
			if _, err := io.ReadFull(c, lb[:]); err != nil {
				return
			}
			q := make([]byte, binary.BigEndian.Uint16(lb[:]))
			if _, err := io.ReadFull(c, q); err != nil {
				return
			}
			frame := make([]byte, 2+len(wantReply))
			binary.BigEndian.PutUint16(frame[:2], uint16(len(wantReply)))
			copy(frame[2:], wantReply)
			_, _ = c.Write(frame)
		},
	}

	pc := newDNSOverTCPPacketConn(dialer, &M.Metadata{DstIP: net.IPv4(8, 8, 8, 8), DstPort: 53})
	defer pc.Close()

	dst := &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 53}
	if _, err := pc.WriteTo([]byte{0x12, 0x34, 0x01, 0x00}, dst); err != nil {
		t.Fatalf("WriteTo failed: %v", err)
	}

	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom failed: %v", err)
	}
	if string(buf[:n]) != string(wantReply) || from.String() != "8.8.8.8:53" {
		t.Fatalf("unexpected reply: %x from %v", buf[:n], from)
	}

	// Verify read deadline triggers net.Error timeout
	_ = pc.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	_, _, err = pc.ReadFrom(buf)
	ne, ok := err.(net.Error)
	if !ok || !ne.Timeout() {
		t.Fatalf("expected timeout error, got %v", err)
	}
}

func TestControlServerAuthAndSSE(t *testing.T) {
	// Reject non-loopback bind
	bus := NewEventBus(false)
	if _, err := startControlServer("0.0.0.0:0", "tok", bus, func() {}); err == nil {
		t.Fatalf("expected loopback enforcement error")
	}

	// Pick an ephemeral free port
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral: %v", err)
	}
	addr := tmpLn.Addr().String()
	_ = tmpLn.Close()

	stopped := make(chan struct{}, 1)
	srv, err := startControlServer(addr, "secret-token", bus, func() {
		select {
		case stopped <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatalf("startControlServer: %v", err)
	}
	defer srv.Close()

	// Unauthorized request must fail
	resp, err := http.Get("http://" + addr + "/status")
	if err != nil {
		t.Fatalf("GET /status: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Authorized SSE stream receives connected event
	bus.Publish(Event{Event: "connected", Info: &TunnelInfo{TunName: "utun9", Proxy: "192.168.43.1:7890"}})
	req, _ := http.NewRequest("GET", "http://"+addr+"/events", nil)
	req.Header.Set("X-Control-Token", "secret-token")
	sseResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer sseResp.Body.Close()

	scanner := bufio.NewScanner(sseResp.Body)
	gotConnected := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			var ev Event
			if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &ev); err == nil && ev.Event == "connected" {
				gotConnected = true
				break
			}
		}
	}
	if !gotConnected {
		t.Fatalf("did not receive connected event over SSE")
	}

	// POST /stop triggers cancel
	stopReq, _ := http.NewRequest("POST", "http://"+addr+"/stop", nil)
	stopReq.Header.Set("X-Control-Token", "secret-token")
	stopResp, err := http.DefaultClient.Do(stopReq)
	if err != nil {
		t.Fatalf("POST /stop: %v", err)
	}
	stopResp.Body.Close()
	if stopResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /stop, got %d", stopResp.StatusCode)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatalf("stop callback was not invoked")
	}
}
