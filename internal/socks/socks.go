package socks

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"pptp2socks/internal/dnsx"
	"pptp2socks/internal/tunnel"
)

const (
	socksVer5 = 0x05

	authNone     = 0x00
	authUserPass = 0x02
	authNoMethod = 0xFF

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess       = 0x00
	repGeneralFail   = 0x01
	repHostUnreach   = 0x04
	repConnRefused   = 0x05
	repCmdNotSupp    = 0x07
	repAtypNotSupp   = 0x08
)

type Server struct {
	listenAddr string
	user       string
	pass       string
	getSession func() tunnel.Session
	resolver   *dnsx.Resolver
	logf       func(string, ...any)

	ln net.Listener
}

func NewServer(listenAddr, user, pass string, getSession func() tunnel.Session, resolver *dnsx.Resolver, logf func(string, ...any)) *Server {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &Server{
		listenAddr: listenAddr,
		user:       user,
		pass:       pass,
		getSession: getSession,
		resolver:   resolver,
		logf:       logf,
	}
}

func (s *Server) ListenAndServe(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listenAddr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.logf("socks5: listening on %s", ln.Addr().String())

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			continue
		}
		go s.handleConn(ctx, c)
	}
}

func (s *Server) Addr() net.Addr {
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

func (s *Server) handleConn(ctx context.Context, c net.Conn) {
	defer c.Close()

	// 1. Greeting
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVer5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	needAuth := s.user != ""
	chosen := byte(authNoMethod)
	for _, m := range methods {
		if needAuth && m == authUserPass {
			chosen = authUserPass
			break
		}
		if !needAuth && m == authNone {
			chosen = authNone
			break
		}
	}
	if _, err := c.Write([]byte{socksVer5, chosen}); err != nil {
		return
	}
	if chosen == authNoMethod {
		return
	}

	// 2. RFC 1929 auth if enabled
	if chosen == authUserPass {
		if !s.handleUserPass(c) {
			return
		}
	}

	// 3. Request
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	if req[0] != socksVer5 {
		return
	}
	cmd := req[1]
	atyp := req[3]

	host, port, atypErr := readAddr(c, atyp)
	if atypErr != nil {
		_ = writeReply(c, repAtypNotSupp, net.IPv4zero, 0)
		return
	}

	sess := s.getSession()
	if sess == nil {
		_ = writeReply(c, repGeneralFail, net.IPv4zero, 0)
		return
	}

	switch cmd {
	case cmdConnect:
		s.handleConnect(ctx, c, sess, atyp, host, port)
	case cmdUDPAssociate:
		s.handleUDPAssociate(ctx, c, sess)
	default:
		_ = writeReply(c, repCmdNotSupp, net.IPv4zero, 0)
	}
}

func (s *Server) handleUserPass(c net.Conn) bool {
	var vh [2]byte
	if _, err := io.ReadFull(c, vh[:]); err != nil {
		return false
	}
	if vh[0] != 0x01 {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	u := make([]byte, int(vh[1]))
	if _, err := io.ReadFull(c, u); err != nil {
		return false
	}
	var pl [1]byte
	if _, err := io.ReadFull(c, pl[:]); err != nil {
		return false
	}
	p := make([]byte, int(pl[0]))
	if _, err := io.ReadFull(c, p); err != nil {
		return false
	}
	if string(u) == s.user && string(p) == s.pass {
		_, _ = c.Write([]byte{0x01, 0x00})
		return true
	}
	_, _ = c.Write([]byte{0x01, 0x01})
	return false
}

func readAddr(r io.Reader, atyp byte) (string, uint16, error) {
	switch atyp {
	case atypIPv4:
		var buf [6]byte
		if _, err := io.ReadFull(r, buf[:]); err != nil {
			return "", 0, err
		}
		return net.IPv4(buf[0], buf[1], buf[2], buf[3]).String(), binary.BigEndian.Uint16(buf[4:6]), nil
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", 0, err
		}
		return string(buf[:l[0]]), binary.BigEndian.Uint16(buf[l[0]:]), nil
	case atypIPv6:
		var buf [18]byte
		_, _ = io.ReadFull(r, buf[:])
		return "", 0, fmt.Errorf("ipv6 unsupported")
	default:
		return "", 0, fmt.Errorf("unknown atyp 0x%x", atyp)
	}
}

func writeReply(w io.Writer, rep byte, ip net.IP, port uint16) error {
	ip4 := ip.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero
	}
	out := []byte{
		socksVer5, rep, 0x00, atypIPv4,
		ip4[0], ip4[1], ip4[2], ip4[3],
		byte(port >> 8), byte(port),
	}
	_, err := w.Write(out)
	return err
}

func (s *Server) handleConnect(ctx context.Context, client net.Conn, sess tunnel.Session, atyp byte, host string, port uint16) {
	dialCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var targetIP net.IP
	if atyp == atypIPv4 {
		targetIP = net.ParseIP(host).To4()
	} else {
		var err error
		targetIP, err = s.resolver.ResolveA(dialCtx, sess, host)
		if err != nil {
			s.logf("socks5: dns %s failed: %v", host, err)
			_ = writeReply(client, repHostUnreach, net.IPv4zero, 0)
			return
		}
	}

	remote, err := sess.DialTCP(dialCtx, targetIP, port)
	if err != nil {
		s.logf("socks5: dial %s:%d failed: %v", targetIP, port, err)
		_ = writeReply(client, repConnRefused, net.IPv4zero, 0)
		return
	}
	defer remote.Close()

	if err := writeReply(client, repSuccess, net.IPv4zero, 0); err != nil {
		return
	}

	relayBidirectional(client, remote)
}

type closeWriter interface {
	CloseWrite() error
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	go copySide(a, b)
	go copySide(b, a)
	wg.Wait()
}

func (s *Server) handleUDPAssociate(ctx context.Context, ctrl net.Conn, sess tunnel.Session) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		_ = writeReply(ctrl, repGeneralFail, net.IPv4zero, 0)
		return
	}
	defer pc.Close()

	uaddr := pc.LocalAddr().(*net.UDPAddr)
	if err := writeReply(ctrl, repSuccess, net.IPv4(127, 0, 0, 1), uint16(uaddr.Port)); err != nil {
		return
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 64)
		for {
			if _, err := ctrl.Read(buf); err != nil {
				_ = pc.Close()
				return
			}
		}
	}()

	var (
		mu        sync.Mutex
		clientAdr net.Addr
		flows     = make(map[string]net.Conn)
	)
	defer func() {
		mu.Lock()
		for _, c := range flows {
			_ = c.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		mu.Lock()
		clientAdr = addr
		mu.Unlock()

		// Parse SOCKS5 UDP header: RSV(2) FRAG(1) ATYP(1) DST.ADDR DST.PORT DATA
		if n < 4 || buf[2] != 0 {
			continue // drop fragmented or malformed
		}
		atyp := buf[3]
		off := 4
		var dstHost string
		var dstIP net.IP
		switch atyp {
		case atypIPv4:
			if n < off+6 {
				continue
			}
			dstIP = net.IPv4(buf[off], buf[off+1], buf[off+2], buf[off+3])
			dstHost = dstIP.String()
			off += 4
		case atypDomain:
			if n < off+1 {
				continue
			}
			dlen := int(buf[off])
			off++
			if n < off+dlen+2 {
				continue
			}
			dstHost = string(buf[off : off+dlen])
			off += dlen
		default:
			continue
		}
		dstPort := binary.BigEndian.Uint16(buf[off : off+2])
		off += 2
		payload := buf[off:n]

		if dstIP == nil {
			dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			ip, err := s.resolver.ResolveA(dctx, sess, dstHost)
			cancel()
			if err != nil {
				continue
			}
			dstIP = ip
		}

		key := fmt.Sprintf("%s:%d", dstIP.String(), dstPort)
		mu.Lock()
		uc, ok := flows[key]
		if !ok {
			var dialErr error
			uc, dialErr = sess.DialUDP(dstIP, dstPort)
			if dialErr != nil {
				mu.Unlock()
				continue
			}
			flows[key] = uc
			go func(k string, c net.Conn, srcIP net.IP, srcPort uint16) {
				defer func() {
					_ = c.Close()
					mu.Lock()
					delete(flows, k)
					mu.Unlock()
				}()
				rbuf := make([]byte, 65535)
				for {
					_ = c.SetReadDeadline(time.Now().Add(60 * time.Second))
					rn, err := c.Read(rbuf)
					if err != nil {
						return
					}
					mu.Lock()
					ca := clientAdr
					mu.Unlock()
					if ca == nil {
						continue
					}
					ip4 := srcIP.To4()
					pkt := make([]byte, 10+rn)
					pkt[3] = atypIPv4
					copy(pkt[4:8], ip4)
					binary.BigEndian.PutUint16(pkt[8:10], srcPort)
					copy(pkt[10:], rbuf[:rn])
					_, _ = pc.WriteTo(pkt, ca)
				}
			}(key, uc, dstIP, dstPort)
		}
		mu.Unlock()

		_, _ = uc.Write(payload)
	}
}
