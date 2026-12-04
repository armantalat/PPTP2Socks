package pptp

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

const (
	greProtoPPP uint16 = 0x880B

	greFlagC   byte = 0x80
	greFlagR   byte = 0x40
	greFlagK   byte = 0x20
	greFlagS   byte = 0x10
	greFlagAck byte = 0x80
	greVer1    byte = 0x01
)

// GRETransport defines the underlying raw GRE packet I/O.
type GRETransport interface {
	WriteGRE(pkt []byte) error
	ReadGRE(buf []byte) ([]byte, error)
	Close() error
}

// EncodeGRE builds an Enhanced GRE packet (RFC 2637).
// If payload is nil/empty and hasAck is true, it encodes an ack-only packet (0x20 0x81).
func EncodeGRE(callID uint16, seq uint32, hasSeq bool, ack uint32, hasAck bool, payload []byte) []byte {
	hdrLen := 8
	if hasSeq {
		hdrLen += 4
	}
	if hasAck {
		hdrLen += 4
	}
	pkt := make([]byte, hdrLen+len(payload))
	flags := greFlagK
	if hasSeq {
		flags |= greFlagS
	}
	ver := greVer1
	if hasAck {
		ver |= greFlagAck
	}
	pkt[0] = flags
	pkt[1] = ver
	binary.BigEndian.PutUint16(pkt[2:4], greProtoPPP)
	binary.BigEndian.PutUint16(pkt[4:6], uint16(len(payload)))
	binary.BigEndian.PutUint16(pkt[6:8], callID)
	off := 8
	if hasSeq {
		binary.BigEndian.PutUint32(pkt[off:off+4], seq)
		off += 4
	}
	if hasAck {
		binary.BigEndian.PutUint32(pkt[off:off+4], ack)
		off += 4
	}
	if len(payload) > 0 {
		copy(pkt[off:], payload)
	}
	return pkt
}

// GREHeader holds parsed Enhanced GRE fields.
type GREHeader struct {
	HasSeq  bool
	HasAck  bool
	CallID  uint16
	Seq     uint32
	Ack     uint32
	Payload []byte
}

// DecodeGRE parses an Enhanced GRE packet (after IP header removal).
func DecodeGRE(pkt []byte) (GREHeader, error) {
	var h GREHeader
	if len(pkt) < 8 {
		return h, fmt.Errorf("GRE packet too short: %d", len(pkt))
	}
	flags := pkt[0]
	ver := pkt[1]
	if (flags&(greFlagC|greFlagR)) != 0 || (flags&greFlagK) == 0 || (ver&0x07) != greVer1 {
		return h, fmt.Errorf("unexpected GRE flags/ver: 0x%02x 0x%02x", flags, ver)
	}
	proto := binary.BigEndian.Uint16(pkt[2:4])
	if proto != greProtoPPP {
		return h, fmt.Errorf("unexpected GRE proto: 0x%04x", proto)
	}
	payloadLen := int(binary.BigEndian.Uint16(pkt[4:6]))
	h.CallID = binary.BigEndian.Uint16(pkt[6:8])
	h.HasSeq = (flags & greFlagS) != 0
	h.HasAck = (ver & greFlagAck) != 0

	off := 8
	if h.HasSeq {
		if len(pkt) < off+4 {
			return h, fmt.Errorf("GRE packet missing seq")
		}
		h.Seq = binary.BigEndian.Uint32(pkt[off : off+4])
		off += 4
	}
	if h.HasAck {
		if len(pkt) < off+4 {
			return h, fmt.Errorf("GRE packet missing ack")
		}
		h.Ack = binary.BigEndian.Uint32(pkt[off : off+4])
		off += 4
	}
	if len(pkt) < off+payloadLen {
		return h, fmt.Errorf("GRE payload truncated: have %d need %d", len(pkt)-off, payloadLen)
	}
	h.Payload = pkt[off : off+payloadLen]
	return h, nil
}

// GREConn manages sequence numbers and delayed ACKs over a GRETransport.
type GREConn struct {
	tr          GRETransport
	localCallID uint16
	peerCallID  uint16

	mu         sync.Mutex
	sendSeq    uint32
	hasRecvSeq bool
	recvSeq    uint32
	ackedSeq   uint32
	ackDirty   bool

	ackWake chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func NewGREConn(tr GRETransport, localCallID, peerCallID uint16) *GREConn {
	g := &GREConn{
		tr:          tr,
		localCallID: localCallID,
		peerCallID:  peerCallID,
		ackWake:     make(chan struct{}, 1),
		closed:      make(chan struct{}),
	}
	go g.ackLoop()
	return g
}

func (g *GREConn) ackLoop() {
	timer := time.NewTimer(100 * time.Millisecond)
	timer.Stop()
	defer timer.Stop()
	pending := false

	for {
		select {
		case <-g.closed:
			return
		case <-g.ackWake:
			if !pending {
				timer.Reset(100 * time.Millisecond)
				pending = true
			}
		case <-timer.C:
			pending = false
			g.sendAckOnly()
		}
	}
}

func (g *GREConn) sendAckOnly() {
	g.mu.Lock()
	if !g.ackDirty {
		g.mu.Unlock()
		return
	}
	ack := g.recvSeq
	g.ackedSeq = ack
	g.ackDirty = false
	pkt := EncodeGRE(g.peerCallID, 0, false, ack, true, nil)
	g.mu.Unlock()

	_ = g.tr.WriteGRE(pkt)
}

// SendFrame sends a PPP frame over Enhanced GRE, piggybacking any pending ACK.
func (g *GREConn) SendFrame(frame []byte) error {
	g.mu.Lock()
	seq := g.sendSeq
	g.sendSeq++
	hasAck := g.ackDirty
	var ack uint32
	if hasAck {
		ack = g.recvSeq
		g.ackedSeq = ack
		g.ackDirty = false
	}
	pkt := EncodeGRE(g.peerCallID, seq, true, ack, hasAck, frame)
	g.mu.Unlock()
	return g.tr.WriteGRE(pkt)
}

// ReadFrame reads the next PPP frame for our localCallID from the GRE transport.
func (g *GREConn) ReadFrame(buf []byte) ([]byte, error) {
	for {
		raw, err := g.tr.ReadGRE(buf)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			continue
		}
		hdr, err := DecodeGRE(raw)
		if err != nil {
			continue
		}
		if hdr.CallID != g.localCallID {
			continue
		}
		if hdr.HasSeq {
			g.mu.Lock()
			if !g.hasRecvSeq || int32(hdr.Seq-g.recvSeq) > 0 {
				g.recvSeq = hdr.Seq
				g.hasRecvSeq = true
				g.ackDirty = true
				select {
				case g.ackWake <- struct{}{}:
				default:
				}
			}
			g.mu.Unlock()
		}
		if len(hdr.Payload) == 0 {
			// ack-only packet
			continue
		}
		out := make([]byte, len(hdr.Payload))
		copy(out, hdr.Payload)
		return out, nil
	}
}

func (g *GREConn) Close() error {
	var err error
	g.once.Do(func() {
		close(g.closed)
		err = g.tr.Close()
	})
	return err
}
