package tunnel

import (
	"context"
	"fmt"
	"net"
	"sync"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const nicID tcpip.NICID = 1

// Session abstracts an active VPN tunnel session for the DNS resolver and SOCKS5 server.
type Session interface {
	DialTCP(ctx context.Context, ip net.IP, port uint16) (net.Conn, error)
	DialUDP(ip net.IP, port uint16) (net.Conn, error)
	DNSServers() []net.IP
}

type Stack struct {
	st   *stack.Stack
	ep   *channel.Endpoint
	dns  []net.IP
	send func([]byte) error

	stopCh chan struct{}
	once   sync.Once
}

func New(localIP net.IP, dns []net.IP, mtu int, send func([]byte) error) (*Stack, error) {
	ip4 := localIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("tunnel: invalid local IPv4 %v", localIP)
	}
	if mtu < 576 {
		mtu = 1400
	}

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	// Enable TCP SACK
	sackOpt := tcpip.TCPSACKEnabled(true)
	if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackOpt); err != nil {
		s.Close()
		return nil, fmt.Errorf("enable SACK: %v", err)
	}

	ep := channel.New(256, uint32(mtu), "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("CreateNIC: %v", err)
	}

	addr := tcpip.AddrFrom4Slice(ip4)
	protoAddr := tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: addr.WithPrefix(),
	}
	if err := s.AddProtocolAddress(nicID, protoAddr, stack.AddressProperties{}); err != nil {
		ep.Close()
		s.Close()
		return nil, fmt.Errorf("AddProtocolAddress: %v", err)
	}

	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         nicID,
		},
	})

	ts := &Stack{
		st:     s,
		ep:     ep,
		dns:    append([]net.IP(nil), dns...),
		send:   send,
		stopCh: make(chan struct{}),
	}
	go ts.outboundLoop()
	return ts, nil
}

func (s *Stack) outboundLoop() {
	for {
		pkt := s.ep.ReadContext(context.Background())
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		raw := v.AsSlice()
		buf := make([]byte, len(raw))
		copy(buf, raw)
		v.Release()
		pkt.DecRef()
		_ = s.send(buf)
	}
}

// InjectInbound delivers a decrypted IPv4 packet from PPP into the gVisor stack.
func (s *Stack) InjectInbound(ipPkt []byte) {
	if len(ipPkt) < 20 {
		return
	}
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(ipPkt),
	})
	s.ep.InjectInbound(header.IPv4ProtocolNumber, pkt)
	pkt.DecRef()
}

func (s *Stack) DNSServers() []net.IP {
	return s.dns
}

func (s *Stack) DialTCP(ctx context.Context, ip net.IP, port uint16) (net.Conn, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("tunnel: IPv4 required, got %v", ip)
	}
	fa := tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4Slice(ip4),
		Port: port,
	}
	return gonet.DialContextTCP(ctx, s.st, fa, ipv4.ProtocolNumber)
}

func (s *Stack) DialUDP(ip net.IP, port uint16) (net.Conn, error) {
	ip4 := ip.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("tunnel: IPv4 required, got %v", ip)
	}
	raddr := &tcpip.FullAddress{
		NIC:  nicID,
		Addr: tcpip.AddrFrom4Slice(ip4),
		Port: port,
	}
	var wq waiter.Queue
	ep, err := s.st.NewEndpoint(udp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		return nil, fmt.Errorf("new udp endpoint: %v", err)
	}
	if err := ep.Connect(*raddr); err != nil {
		ep.Close()
		return nil, fmt.Errorf("connect udp: %v", err)
	}
	return gonet.NewUDPConn(&wq, ep), nil
}

func (s *Stack) Close() {
	s.once.Do(func() {
		close(s.stopCh)
		s.ep.Close()
		s.st.Close()
	})
}
