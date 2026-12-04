package socks

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"pptp2socks/internal/dnsx"
	"pptp2socks/internal/tunnel"
)

type fakeSession struct {
	echoAddr string
}

func (f *fakeSession) DialTCP(ctx context.Context, ip net.IP, port uint16) (net.Conn, error) {
	return net.DialTimeout("tcp", f.echoAddr, 2*time.Second)
}

func (f *fakeSession) DialUDP(ip net.IP, port uint16) (net.Conn, error) {
	return nil, fmt.Errorf("not implemented")
}

func (f *fakeSession) DNSServers() []net.IP { return nil }

func TestSOCKS5DownAuthAndConnect(t *testing.T) {
	// Start local echo server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	var sess atomic.Value
	srv := NewServer("127.0.0.1:0", "u1", "p1", func() tunnel.Session {
		if v := sess.Load(); v != nil {
			return v.(tunnel.Session)
		}
		return nil
	}, dnsx.New(nil), nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = srv.ListenAndServe(ctx) }()

	// Wait for listener
	var addr string
	for i := 0; i < 50; i++ {
		if a := srv.Addr(); a != nil {
			addr = a.String()
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if addr == "" {
		t.Fatal("socks5 server failed to bind")
	}

	// 1. Session down -> expect reply 0x01
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c1.Write([]byte{0x05, 0x01, 0x02})
	var mrep [2]byte
	if _, err := io.ReadFull(c1, mrep[:]); err != nil || mrep != [2]byte{0x05, 0x02} {
		t.Fatalf("unexpected method reply: %x err=%v", mrep, err)
	}
	_, _ = c1.Write([]byte{0x01, 2, 'u', '1', 2, 'p', '1'})
	if _, err := io.ReadFull(c1, mrep[:]); err != nil || mrep != [2]byte{0x01, 0x00} {
		t.Fatalf("unexpected auth reply: %x err=%v", mrep, err)
	}
	_, _ = c1.Write([]byte{0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x00, 0x50})
	var rep [10]byte
	if _, err := io.ReadFull(c1, rep[:]); err != nil || rep[1] != repGeneralFail {
		t.Fatalf("expected 0x01 when session down, got %x err=%v", rep, err)
	}
	_ = c1.Close()

	// 2. Session up -> CONNECT + bidirectional echo
	sess.Store(tunnel.Session(&fakeSession{echoAddr: echoLn.Addr().String()}))
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_, _ = c2.Write([]byte{0x05, 0x01, 0x02})
	_, _ = io.ReadFull(c2, mrep[:])
	_, _ = c2.Write([]byte{0x01, 2, 'u', '1', 2, 'p', '1'})
	_, _ = io.ReadFull(c2, mrep[:])
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
	binary.BigEndian.PutUint16(req[8:10], 80)
	_, _ = c2.Write(req)
	if _, err := io.ReadFull(c2, rep[:]); err != nil || rep[1] != repSuccess {
		t.Fatalf("expected 0x00 on CONNECT, got %x err=%v", rep, err)
	}
	msg := "hello-socks5"
	_, _ = c2.Write([]byte(msg))
	if tc, ok := c2.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	got, err := io.ReadAll(c2)
	if err != nil || !strings.EqualFold(string(got), msg) {
		t.Fatalf("echo mismatch: got %q err=%v", string(got), err)
	}
}
