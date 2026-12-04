//go:build linux

package androidnet

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// nonVpnUID is outside Android user 0's VPN uidrange (0-99999).
// Setting fsuid on the OS thread during socket() stamps sk->sk_uid with this UID
// while keeping euid=0 (CAP_NET_RAW / CAP_NET_ADMIN), so Android netd's
// SockDiag::destroySockets(0-99999) won't abort our PPTP control socket
// when Arman VPN / v2rayNG starts.
const nonVpnUID = 200000

// ResolveMark resolves the socket mark and detected interface to use on Android.
func ResolveMark(fwmark, iface string) (uint32, string, error) {
	if strings.EqualFold(strings.TrimSpace(fwmark), "auto") {
		out, err := runIPRule()
		if err != nil {
			return 0, "", err
		}
		mark, detected, err := ParseIPRule(out, iface)
		if err != nil {
			return 0, "", fmt.Errorf("%w\nFull `ip rule` output:\n%s", err, strings.TrimSpace(out))
		}
		return mark, detected, nil
	}
	m, err := ParseMarkValue(fwmark)
	return m, iface, err
}

func runIPRule() (string, error) {
	for _, bin := range []string{"/system/bin/ip", "ip"} {
		out, err := exec.Command(bin, "rule").CombinedOutput()
		if err == nil {
			return string(out), nil
		}
	}
	return "", fmt.Errorf("failed to execute `/system/bin/ip rule` or `ip rule`")
}

func applySocketOpts(fd uintptr, mark uint32, iface string) error {
	if mark != 0 {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(mark)); err != nil {
			return fmt.Errorf("setsockopt SO_MARK=0x%x: %w", mark, err)
		}
	}
	if iface != "" && !strings.EqualFold(iface, "auto") {
		if err := syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface); err != nil {
			return fmt.Errorf("setsockopt SO_BINDTODEVICE=%s: %w", iface, err)
		}
	}
	return nil
}

func DialTCP(ctx context.Context, addr string, mark uint32, iface string) (net.Conn, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = unix.Setfsuid(nonVpnUID)
	defer func() { _ = unix.Setfsuid(0) }()

	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = applySocketOpts(fd, mark, iface)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return d.DialContext(ctx, "tcp4", addr)
}

func DialUDP(ctx context.Context, addr string, mark uint32, iface string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sockErr = applySocketOpts(fd, mark, iface)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	return d.DialContext(ctx, "udp4", addr)
}

const ipProtoGRE = 47

type RawGREConn struct {
	file   *os.File
	peerIP net.IP
}

func OpenRawGRE(remoteIP net.IP, mark uint32, iface string) (*RawGREConn, error) {
	ip4 := remoteIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("OpenRawGRE requires IPv4 address, got %v", remoteIP)
	}
	runtime.LockOSThread()
	_ = unix.Setfsuid(nonVpnUID)
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, ipProtoGRE)
	_ = unix.Setfsuid(0)
	runtime.UnlockOSThread()
	if err != nil {
		return nil, fmt.Errorf("socket(AF_INET, SOCK_RAW, IPPROTO_GRE): %w", err)
	}
	if err := applySocketOpts(uintptr(fd), mark, iface); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], ip4)
	if err := syscall.Connect(fd, &sa); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("connect raw GRE to %s: %w", ip4, err)
	}
	if err := syscall.SetNonblock(fd, true); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("setnonblock raw GRE: %w", err)
	}
	f := os.NewFile(uintptr(fd), "raw-gre")
	if f == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("os.NewFile returned nil for raw GRE fd")
	}
	return &RawGREConn{file: f, peerIP: ip4}, nil
}

func (g *RawGREConn) WriteGRE(pkt []byte) error {
	n, err := g.file.Write(pkt)
	if err != nil {
		return err
	}
	if n != len(pkt) {
		return io.ErrShortWrite
	}
	return nil
}

func (g *RawGREConn) ReadGRE(buf []byte) ([]byte, error) {
	n, err := g.file.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 20 || buf[0]>>4 != 4 {
		return nil, nil
	}
	ihl := int(buf[0]&0x0f) * 4
	if ihl < 20 || n <= ihl || buf[9] != ipProtoGRE {
		return nil, nil
	}
	src := net.IP(buf[12:16])
	if !src.Equal(g.peerIP) {
		return nil, nil
	}
	return buf[ihl:n], nil
}

func (g *RawGREConn) SetReadDeadline(t time.Time) error {
	return g.file.SetReadDeadline(t)
}

func (g *RawGREConn) Close() error {
	return g.file.Close()
}

func ResolveServerHost(ctx context.Context, host string, mark uint32, iface string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		return nil, fmt.Errorf("only IPv4 server addresses are supported: %s", host)
	}
	servers := dumpsysDNSServers(iface)
	// Fallback to public DNS over protected UDP if dumpsys yields none
	if len(servers) == 0 {
		servers = []string{"1.1.1.1", "8.8.8.8"}
	}
	for _, srv := range servers {
		ip, err := queryAProtected(ctx, host, srv, mark, iface)
		if err == nil && ip != nil {
			return ip, nil
		}
	}
	return nil, fmt.Errorf("failed to resolve %q via protected DNS servers %v", host, servers)
}

var dnsServersLineRe = regexp.MustCompile(`DnsAddresses:\s*\[([^\]]+)\]`)
var ipv4InListRe = regexp.MustCompile(`(\d{1,3}(?:\.\d{1,3}){3})`)

func dumpsysDNSServers(iface string) []string {
	out, err := exec.Command("/system/bin/dumpsys", "connectivity").CombinedOutput()
	if err != nil {
		out, err = exec.Command("dumpsys", "connectivity").CombinedOutput()
		if err != nil {
			return nil
		}
	}
	var found []string
	seen := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		if iface != "" && iface != "auto" && !strings.Contains(line, iface) && !strings.Contains(line, "WIFI") {
			continue
		}
		m := dnsServersLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, ipMatch := range ipv4InListRe.FindAllString(m[1], -1) {
			if ip := net.ParseIP(ipMatch); ip != nil && ip.To4() != nil && !seen[ipMatch] {
				seen[ipMatch] = true
				found = append(found, ipMatch)
			}
		}
	}
	return found
}

func queryAProtected(ctx context.Context, host, serverIP string, mark uint32, iface string) (net.IP, error) {
	qName, err := dnsmessage.NewName(strings.TrimSuffix(host, ".") + ".")
	if err != nil {
		return nil, err
	}
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qName,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, err
	}
	conn, err := DialUDP(ctx, net.JoinHostPort(serverIP, "53"), mark, iface)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	var p dnsmessage.Parser
	if _, err := p.Start(resp[:n]); err != nil {
		return nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	for {
		h, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if h.Type == dnsmessage.TypeA {
			a, err := p.AResource()
			if err == nil {
				return net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]), nil
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
	return nil, fmt.Errorf("no A record in response from %s", serverIP)
}
