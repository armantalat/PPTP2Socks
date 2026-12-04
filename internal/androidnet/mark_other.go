//go:build !linux

package androidnet

import (
	"context"
	"fmt"
	"net"
	"time"
)

func ResolveMark(fwmark, iface string) (uint32, string, error) {
	if fwmark == "auto" {
		return 0, iface, fmt.Errorf("auto fwmark resolution is only supported on Android/Linux")
	}
	m, err := ParseMarkValue(fwmark)
	return m, iface, err
}

func DialTCP(ctx context.Context, addr string, mark uint32, iface string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp4", addr)
}

func DialUDP(ctx context.Context, addr string, mark uint32, iface string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "udp4", addr)
}

type RawGREConn struct{}

func OpenRawGRE(remoteIP net.IP, mark uint32, iface string) (*RawGREConn, error) {
	return nil, fmt.Errorf("raw GRE sockets are only supported on Linux/Android")
}

func (g *RawGREConn) WriteGRE(pkt []byte) error          { return fmt.Errorf("unsupported") }
func (g *RawGREConn) ReadGRE(buf []byte) ([]byte, error) { return nil, fmt.Errorf("unsupported") }
func (g *RawGREConn) SetReadDeadline(t time.Time) error  { return nil }
func (g *RawGREConn) Close() error                       { return nil }

func ResolveServerHost(ctx context.Context, host string, mark uint32, iface string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		return nil, fmt.Errorf("only IPv4 supported: %s", host)
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %s: %w", host, err)
	}
	return ips[0].To4(), nil
}
