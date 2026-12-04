package ppp

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
)

type LCP struct {
	fsm        *FSM
	mru        uint16
	magic      uint32
	peerMRU    uint16
	useMRU     bool
	useMagic   bool
	logf       func(string, ...any)
	sendRaw    func(uint16, []byte) error
	mu         sync.Mutex
	missedEcho int
}

func NewLCP(mru uint16, send func(uint16, []byte) error, logf func(string, ...any)) *LCP {
	var b [4]byte
	var magic uint32
	for magic == 0 {
		_, _ = rand.Read(b[:])
		magic = binary.BigEndian.Uint32(b[:])
	}
	l := &LCP{
		mru:      mru,
		magic:    magic,
		peerMRU:  1500,
		useMRU:   true,
		useMagic: true,
		logf:     logf,
		sendRaw:  send,
	}
	l.fsm = NewFSM("lcp", ProtoLCP, send, logf, l.buildReq, l.handleReq, l.handleNak, l.handleRej)
	l.fsm.SetExtHandler(l.handleExt)
	return l
}

func (l *LCP) buildReq() []Option {
	var opts []Option
	if l.useMRU {
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, l.mru)
		opts = append(opts, Option{Type: 1, Data: b})
	}
	if l.useMagic {
		b := make([]byte, 4)
		binary.BigEndian.PutUint32(b, l.magic)
		opts = append(opts, Option{Type: 5, Data: b})
	}
	return opts
}

func (l *LCP) handleReq(opts []Option) (ack, nak, rej []Option) {
	for _, o := range opts {
		switch o.Type {
		case 1: // MRU
			if len(o.Data) == 2 {
				l.mu.Lock()
				l.peerMRU = binary.BigEndian.Uint16(o.Data)
				l.mu.Unlock()
				ack = append(ack, o)
			} else {
				rej = append(rej, o)
			}
		case 2: // ACCM
			ack = append(ack, o)
		case 3: // Auth Protocol
			if len(o.Data) == 3 && o.Data[0] == 0xC2 && o.Data[1] == 0x23 && o.Data[2] == 0x81 {
				ack = append(ack, o)
			} else {
				nak = append(nak, Option{Type: 3, Data: []byte{0xC2, 0x23, 0x81}})
			}
		case 5: // Magic
			ack = append(ack, o)
		case 7, 8: // PFC, ACFC
			ack = append(ack, o)
		default: // Callback (13), Multilink (17,18,19), unknown
			rej = append(rej, o)
		}
	}
	return ack, nak, rej
}

func (l *LCP) handleNak(opts []Option) {
	for _, o := range opts {
		if o.Type == 1 && len(o.Data) == 2 {
			v := binary.BigEndian.Uint16(o.Data)
			if v >= 576 && v <= 1500 {
				l.mru = v
			}
		} else if o.Type == 5 && len(o.Data) == 4 {
			var b [4]byte
			_, _ = rand.Read(b[:])
			l.magic = binary.BigEndian.Uint32(b[:])
		}
	}
}

func (l *LCP) handleRej(opts []Option) {
	for _, o := range opts {
		if o.Type == 1 {
			l.useMRU = false
		} else if o.Type == 5 {
			l.useMagic = false
		}
	}
}

func (l *LCP) handleExt(code, id byte, data []byte) bool {
	switch code {
	case CodeEchoReq:
		var rep [4]byte
		binary.BigEndian.PutUint32(rep[:], l.magic)
		_ = l.fsm.SendExt(CodeEchoRep, id, rep[:])
		return true
	case CodeEchoRep:
		l.mu.Lock()
		l.missedEcho = 0
		l.mu.Unlock()
		return true
	case CodeProtoRej:
		if len(data) >= 2 {
			p := binary.BigEndian.Uint16(data[:2])
			l.logf("lcp: peer sent Protocol-Reject for 0x%04x", p)
		}
		return true
	case 11: // Discard-Request
		return true
	}
	return false
}

func (l *LCP) SendEcho() bool {
	l.mu.Lock()
	l.missedEcho++
	missed := l.missedEcho
	l.mu.Unlock()
	if missed > 4 {
		return false
	}
	var req [4]byte
	binary.BigEndian.PutUint32(req[:], l.magic)
	_ = l.fsm.SendExt(CodeEchoReq, l.fsm.NextID(), req[:])
	return true
}

func (l *LCP) SendProtoReject(proto uint16, payload []byte) {
	maxPayload := int(l.mru) - 6
	if maxPayload < 0 {
		maxPayload = 0
	}
	if len(payload) > maxPayload {
		payload = payload[:maxPayload]
	}
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf[0:2], proto)
	copy(buf[2:], payload)
	_ = l.fsm.SendExt(CodeProtoRej, l.fsm.NextID(), buf)
}

func (l *LCP) PeerMRU() uint16 {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.peerMRU
}
