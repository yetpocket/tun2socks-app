package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/xjasonlyu/tun2socks/v2/metadata"
	"github.com/xjasonlyu/tun2socks/v2/proxy"
)

// smartSocks5Dialer wraps tun2socks's SOCKS5 proxy to provide transparent
// DNS-over-TCP fallback when a SOCKS5 server does not support UDP ASSOCIATE
// (for example ssh -D or lightweight TCP-only SOCKS5 servers).
type smartSocks5Dialer struct {
	inner          proxy.Proxy
	udpUnsupported atomic.Bool
	warnedOnce     sync.Once
	logFn          func(string)
}

func newSmartSocks5Dialer(inner proxy.Proxy, logFn func(string)) *smartSocks5Dialer {
	return &smartSocks5Dialer{
		inner: inner,
		logFn: logFn,
	}
}

func (d *smartSocks5Dialer) DialContext(ctx context.Context, metadata *M.Metadata) (net.Conn, error) {
	return d.inner.DialContext(ctx, metadata)
}

func (d *smartSocks5Dialer) DialUDP(metadata *M.Metadata) (net.PacketConn, error) {
	if metadata != nil && metadata.DstPort == 53 && d.udpUnsupported.Load() {
		return newDNSOverTCPPacketConn(d.inner, metadata), nil
	}

	pc, err := d.inner.DialUDP(metadata)
	if err == nil {
		return pc, nil
	}

	if metadata != nil && metadata.DstPort == 53 && isUDPUnsupportedErr(err) {
		d.udpUnsupported.Store(true)
		d.warnedOnce.Do(func() {
			if d.logFn != nil {
				d.logFn("SOCKS5 server does not support UDP ASSOCIATE; automatically falling back to DNS-over-TCP via SOCKS5")
			}
		})
		return newDNSOverTCPPacketConn(d.inner, metadata), nil
	}

	return nil, err
}

func isUDPUnsupportedErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not supported") ||
		strings.Contains(msg, "command") ||
		strings.Contains(msg, "handshake") ||
		strings.Contains(msg, "eof") ||
		strings.Contains(msg, "reset")
}

type dnsRespPacket struct {
	data []byte
	from net.Addr
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// dnsOverTCPPacketConn implements net.PacketConn by tunneling each DNS datagram
// over a SOCKS5 TCP connection using RFC 1035 2-byte length framing.
type dnsOverTCPPacketConn struct {
	dialer   proxy.Dialer
	metadata *M.Metadata

	respCh chan dnsRespPacket
	doneCh chan struct{}

	mu           sync.Mutex
	closed       bool
	readDeadline time.Time
	deadlineCh   chan struct{}
}

func newDNSOverTCPPacketConn(dialer proxy.Dialer, metadata *M.Metadata) *dnsOverTCPPacketConn {
	return &dnsOverTCPPacketConn{
		dialer:     dialer,
		metadata:   metadata,
		respCh:     make(chan dnsRespPacket, 16),
		doneCh:     make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
}

func (c *dnsOverTCPPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if len(p) == 0 || len(p) > 65535 {
		return 0, fmt.Errorf("invalid DNS payload size: %d", len(p))
	}

	select {
	case <-c.doneCh:
		return 0, net.ErrClosed
	default:
	}

	payload := make([]byte, len(p))
	copy(payload, p)

	dstMeta := &M.Metadata{
		Network: M.TCP,
		DstIP:   c.metadata.DstIP,
		DstPort: c.metadata.DstPort,
	}
	replyFrom := addr
	if udpAddr, ok := addr.(*net.UDPAddr); ok && udpAddr != nil {
		dstMeta.DstIP = udpAddr.IP
		dstMeta.DstPort = uint16(udpAddr.Port)
	} else if replyFrom == nil {
		replyFrom = &net.UDPAddr{IP: c.metadata.DstIP, Port: int(c.metadata.DstPort)}
	}

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()

		conn, err := c.dialer.DialContext(ctx, dstMeta)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(6 * time.Second))

		resp, err := exchangeDNSOverTCP(conn, payload)
		if err != nil {
			return
		}

		select {
		case c.respCh <- dnsRespPacket{data: resp, from: replyFrom}:
		case <-c.doneCh:
		}
	}()

	return len(p), nil
}

func exchangeDNSOverTCP(rw io.ReadWriter, query []byte) ([]byte, error) {
	if len(query) > 65535 {
		return nil, errors.New("dns query too large")
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)))
	copy(frame[2:], query)

	if _, err := rw.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(rw, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen == 0 {
		return nil, errors.New("empty dns tcp response")
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(rw, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *dnsOverTCPPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		c.mu.Lock()
		if c.closed {
			c.mu.Unlock()
			return 0, nil, net.ErrClosed
		}
		deadline := c.readDeadline
		dCh := c.deadlineCh
		c.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, nil, timeoutError{}
			}
			timer = time.NewTimer(wait)
			timerCh = timer.C
		}

		select {
		case pkt := <-c.respCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, pkt.from, nil
		case <-c.doneCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, timeoutError{}
		case <-dCh:
			if timer != nil {
				timer.Stop()
			}
			// Read deadline updated; re-evaluate loop.
		}
	}
}

func (c *dnsOverTCPPacketConn) Close() error {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		close(c.doneCh)
	}
	c.mu.Unlock()
	return nil
}

func (c *dnsOverTCPPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (c *dnsOverTCPPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *dnsOverTCPPacketConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.readDeadline = t
	old := c.deadlineCh
	c.deadlineCh = make(chan struct{})
	close(old)
	c.mu.Unlock()
	return nil
}

func (c *dnsOverTCPPacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}
