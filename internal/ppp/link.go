package ppp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// FrameTransport sends and receives raw PPP frames (e.g. *pptp.GREConn).
type FrameTransport interface {
	SendFrame(frame []byte) error
	ReadFrame(buf []byte) ([]byte, error)
	Close() error
}

type ReadyInfo struct {
	LocalIP net.IP
	PeerIP  net.IP
	DNS     []net.IP
	MTU     int
}

// Link runs LCP -> MS-CHAPv2 -> CCP (MPPE-128 required) -> IPCP over a FrameTransport.
type Link struct {
	tr   FrameTransport
	mru  uint16
	logf func(string, ...any)

	lcp  *LCP
	chap *CHAP
	ccp  *CCP
	ipcp *IPCP

	onIP    func([]byte)
	errCh   chan error
	readyCh chan ReadyInfo
	once    sync.Once
	closed  chan struct{}
}

func NewLink(tr FrameTransport, username, password string, mru int, onIP func([]byte), logf func(string, ...any)) *Link {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if mru < 576 || mru > 1500 {
		mru = 1400
	}
	lnk := &Link{
		tr:      tr,
		mru:     uint16(mru),
		logf:    logf,
		onIP:    onIP,
		errCh:   make(chan error, 4),
		readyCh: make(chan ReadyInfo, 1),
		closed:  make(chan struct{}),
	}

	send := lnk.sendRaw
	lnk.lcp = NewLCP(lnk.mru, send, logf)
	lnk.chap = NewCHAP(username, password, send, logf)
	lnk.ccp = NewCCP(send, logf)
	lnk.ipcp = NewIPCP(send, logf)

	lnk.lcp.fsm.SetCallbacks(func() {
		logf("lcp: opened (peer_mru=%d)", lnk.lcp.PeerMRU())
	}, func() {
		lnk.fail(fmt.Errorf("lcp closed"))
	})

	lnk.chap.onSuccess = func(masterKey [16]byte) {
		lnk.ccp.SetMasterKey(masterKey)
		lnk.ccp.fsm.Start()
		// Start CCP 10s deadline watchdog (encryption required)
		go func() {
			select {
			case <-lnk.closed:
				return
			case <-time.After(10 * time.Second):
				if !lnk.ccp.IsOpen() {
					lnk.fail(fmt.Errorf("ccp did not open within 10s (MPPE required)"))
				}
			}
		}()
	}
	lnk.chap.onFail = func(err error) {
		lnk.fail(err)
	}

	lnk.ccp.onReject = func(err error) {
		lnk.fail(err)
	}
	lnk.ccp.fsm.SetCallbacks(func() {
		if err := lnk.ccp.InitMPPE(); err != nil {
			lnk.fail(err)
			return
		}
		lnk.ipcp.fsm.Start()
	}, func() {
		lnk.fail(fmt.Errorf("ccp closed"))
	})

	lnk.ipcp.fsm.SetCallbacks(func() {
		localIP, peerIP, dns := lnk.ipcp.Addresses()
		if localIP == nil {
			lnk.fail(fmt.Errorf("ipcp opened without local IP"))
			return
		}
		mtu := int(lnk.mru)
		if pm := int(lnk.lcp.PeerMRU()); pm > 0 && pm < mtu {
			mtu = pm
		}
		logf("ipcp: local_ip=%s peer_ip=%s dns=%v mtu=%d", localIP, peerIP, dns, mtu)
		select {
		case lnk.readyCh <- ReadyInfo{LocalIP: localIP, PeerIP: peerIP, DNS: dns, MTU: mtu}:
		default:
		}
	}, func() {
		lnk.fail(fmt.Errorf("ipcp closed"))
	})

	return lnk
}

func (l *Link) sendRaw(proto uint16, payload []byte) error {
	return l.tr.SendFrame(EncodeFrame(proto, payload))
}

func (l *Link) fail(err error) {
	select {
	case l.errCh <- err:
	default:
	}
}

// Start begins LCP negotiation and waits until IPCP is up or ctx/error terminates.
func (l *Link) Start(ctx context.Context) (ReadyInfo, error) {
	go l.readLoop()
	go l.echoLoop()
	l.lcp.fsm.Start()

	select {
	case <-ctx.Done():
		l.Close()
		return ReadyInfo{}, ctx.Err()
	case err := <-l.errCh:
		l.Close()
		return ReadyInfo{}, err
	case info := <-l.readyCh:
		return info, nil
	}
}

// Wait blocks until the PPP link terminates.
func (l *Link) Wait(ctx context.Context) error {
	select {
	case <-ctx.Done():
		l.lcp.fsm.SendTerminate()
		l.Close()
		return ctx.Err()
	case err := <-l.errCh:
		l.Close()
		return err
	}
}

// SendIP encrypts and transmits an IPv4 packet over MPPE + GRE.
// Refuses to send unencrypted IP if CCP is not open.
func (l *Link) SendIP(pkt []byte) error {
	if !l.ccp.IsOpen() {
		return fmt.Errorf("refusing to send unencrypted IP before CCP opens")
	}
	enc, err := l.ccp.Encrypt(ProtoIP, pkt)
	if err != nil {
		return err
	}
	return l.sendRaw(ProtoMPPE, enc)
}

func (l *Link) readLoop() {
	buf := make([]byte, 4096)
	for {
		frame, err := l.tr.ReadFrame(buf)
		if err != nil {
			l.fail(fmt.Errorf("gre read: %w", err))
			return
		}
		proto, payload, err := DecodeFrame(frame)
		if err != nil {
			continue
		}
		switch proto {
		case ProtoLCP:
			l.lcp.fsm.HandlePacket(payload)
		case ProtoCHAP:
			l.chap.HandlePacket(payload)
		case ProtoCCP:
			l.ccp.fsm.HandlePacket(payload)
		case ProtoIPCP:
			l.ipcp.fsm.HandlePacket(payload)
		case ProtoMPPE:
			innerProto, innerPayload, err := l.ccp.Decrypt(payload)
			if err != nil {
				if errors.Is(err, ErrMPPEFatal) {
					l.fail(err)
					return
				}
				continue
			}
			switch innerProto {
			case ProtoIP:
				if l.onIP != nil {
					l.onIP(innerPayload)
				}
			default:
				l.lcp.SendProtoReject(innerProto, innerPayload)
			}
		case ProtoIP:
			// Never accept unencrypted IP when encryption is required
			l.logf("ppp: dropping unencrypted IP packet (len=%d)", len(payload))
		default:
			l.lcp.SendProtoReject(proto, payload)
		}
	}
}

func (l *Link) echoLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-l.closed:
			return
		case <-ticker.C:
			if !l.lcp.SendEcho() {
				l.fail(fmt.Errorf("lcp echo timeout (4 missed)"))
				return
			}
		}
	}
}

func (l *Link) Close() {
	l.once.Do(func() {
		close(l.closed)
		l.lcp.fsm.Stop()
		l.ccp.fsm.Stop()
		l.ipcp.fsm.Stop()
		_ = l.tr.Close()
	})
}
