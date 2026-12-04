package ppp

import (
	"net"
	"sync"
)

type IPCP struct {
	fsm      *FSM
	mu       sync.Mutex
	localIP  net.IP
	peerIP   net.IP
	dns1     net.IP
	dns2     net.IP
	wantIP   bool
	wantDNS1 bool
	wantDNS2 bool
	logf     func(string, ...any)
}

func NewIPCP(send func(uint16, []byte) error, logf func(string, ...any)) *IPCP {
	i := &IPCP{
		localIP:  net.IPv4(0, 0, 0, 0).To4(),
		dns1:     net.IPv4(0, 0, 0, 0).To4(),
		dns2:     net.IPv4(0, 0, 0, 0).To4(),
		wantIP:   true,
		wantDNS1: true,
		wantDNS2: true,
		logf:     logf,
	}
	i.fsm = NewFSM("ipcp", ProtoIPCP, send, logf, i.buildReq, i.handleReq, i.handleNak, i.handleRej)
	return i
}

func (i *IPCP) buildReq() []Option {
	i.mu.Lock()
	defer i.mu.Unlock()
	var opts []Option
	if i.wantIP {
		opts = append(opts, Option{Type: 3, Data: append([]byte(nil), i.localIP...)})
	}
	if i.wantDNS1 {
		opts = append(opts, Option{Type: 129, Data: append([]byte(nil), i.dns1...)})
	}
	if i.wantDNS2 {
		opts = append(opts, Option{Type: 131, Data: append([]byte(nil), i.dns2...)})
	}
	return opts
}

func (i *IPCP) handleReq(opts []Option) (ack, nak, rej []Option) {
	for _, o := range opts {
		if o.Type == 3 && len(o.Data) == 4 {
			i.mu.Lock()
			i.peerIP = net.IPv4(o.Data[0], o.Data[1], o.Data[2], o.Data[3]).To4()
			i.mu.Unlock()
			ack = append(ack, o)
		} else {
			rej = append(rej, o)
		}
	}
	return ack, nak, rej
}

func (i *IPCP) handleNak(opts []Option) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, o := range opts {
		if len(o.Data) != 4 {
			continue
		}
		ip := net.IPv4(o.Data[0], o.Data[1], o.Data[2], o.Data[3]).To4()
		switch o.Type {
		case 3:
			i.localIP = ip
		case 129:
			i.dns1 = ip
		case 131:
			i.dns2 = ip
		}
	}
}

func (i *IPCP) handleRej(opts []Option) {
	i.mu.Lock()
	defer i.mu.Unlock()
	for _, o := range opts {
		switch o.Type {
		case 3:
			i.wantIP = false
		case 129:
			i.wantDNS1 = false
		case 131:
			i.wantDNS2 = false
		}
	}
}

func (i *IPCP) Addresses() (localIP, peerIP net.IP, dns []net.IP) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.localIP != nil && !i.localIP.IsUnspecified() {
		localIP = i.localIP
	}
	if i.peerIP != nil && !i.peerIP.IsUnspecified() {
		peerIP = i.peerIP
	}
	if i.wantDNS1 && i.dns1 != nil && !i.dns1.IsUnspecified() {
		dns = append(dns, i.dns1)
	}
	if i.wantDNS2 && i.dns2 != nil && !i.dns2.IsUnspecified() {
		dns = append(dns, i.dns2)
	}
	return localIP, peerIP, dns
}
