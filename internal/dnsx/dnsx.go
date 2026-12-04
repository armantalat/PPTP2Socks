package dnsx

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"pptp2socks/internal/tunnel"
)

type cacheEntry struct {
	ip      net.IP
	expires time.Time
}

// Resolver resolves IPv4 A records over the active tunnel session with a TTL cache.
type Resolver struct {
	fallbackDNS []net.IP

	mu    sync.Mutex
	cache map[string]cacheEntry
}

func New(fallback []string) *Resolver {
	var ips []net.IP
	for _, s := range fallback {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				ips = append(ips, ip4)
			}
		}
	}
	if len(ips) == 0 {
		ips = []net.IP{net.IPv4(1, 1, 1, 1), net.IPv4(8, 8, 8, 8)}
	}
	return &Resolver{
		fallbackDNS: ips,
		cache:       make(map[string]cacheEntry),
	}
}

func (r *Resolver) ClearCache() {
	r.mu.Lock()
	r.cache = make(map[string]cacheEntry)
	r.mu.Unlock()
}

func (r *Resolver) ResolveA(ctx context.Context, sess tunnel.Session, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return ip4, nil
		}
		return nil, fmt.Errorf("IPv6 not supported: %s", host)
	}
	key := strings.ToLower(strings.TrimSuffix(host, "."))

	r.mu.Lock()
	if ent, ok := r.cache[key]; ok && time.Now().Before(ent.expires) {
		r.mu.Unlock()
		return ent.ip, nil
	}
	r.mu.Unlock()

	if sess == nil {
		return nil, fmt.Errorf("tunnel session down")
	}

	var servers []net.IP
	seen := make(map[string]bool)
	for _, s := range append(append([]net.IP(nil), sess.DNSServers()...), r.fallbackDNS...) {
		if s == nil {
			continue
		}
		ip4 := s.To4()
		if ip4 == nil || ip4.IsUnspecified() {
			continue
		}
		if !seen[ip4.String()] {
			seen[ip4.String()] = true
			servers = append(servers, ip4)
		}
	}

	var lastErr error
	for _, srv := range servers {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ip, ttl, err := queryA(ctx, sess, srv, key)
		if err == nil && ip != nil {
			if ttl < 15*time.Second {
				ttl = 15 * time.Second
			}
			if ttl > 10*time.Minute {
				ttl = 10 * time.Minute
			}
			r.mu.Lock()
			r.cache[key] = cacheEntry{ip: ip, expires: time.Now().Add(ttl)}
			r.mu.Unlock()
			return ip, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no DNS servers available")
	}
	return nil, lastErr
}

func queryA(ctx context.Context, sess tunnel.Session, serverIP net.IP, host string) (net.IP, time.Duration, error) {
	qName, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, 0, err
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	qid := binary.BigEndian.Uint16(idb[:])

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: qid, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qName,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	wire, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}

	conn, err := sess.DialUDP(serverIP, 53)
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	deadline := time.Now().Add(3 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(wire); err != nil {
		return nil, 0, err
	}
	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, 0, err
	}

	var p dnsmessage.Parser
	hdr, err := p.Start(resp[:n])
	if err != nil {
		return nil, 0, err
	}
	if hdr.ID != qid {
		return nil, 0, fmt.Errorf("dns ID mismatch")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, err
	}
	for {
		ah, err := p.AnswerHeader()
		if err != nil {
			break
		}
		if ah.Type == dnsmessage.TypeA {
			a, err := p.AResource()
			if err == nil {
				return net.IPv4(a.A[0], a.A[1], a.A[2], a.A[3]), time.Duration(ah.TTL) * time.Second, nil
			}
		} else {
			_ = p.SkipAnswer()
		}
	}
	return nil, 0, fmt.Errorf("no A record for %s from %s", host, serverIP)
}
