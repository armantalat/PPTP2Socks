package ppp

import (
	"encoding/binary"
	"fmt"
	"sync"
	"time"
)

const (
	CodeConfReq  byte = 1
	CodeConfAck  byte = 2
	CodeConfNak  byte = 3
	CodeConfRej  byte = 4
	CodeTermReq  byte = 5
	CodeTermAck  byte = 6
	CodeCodeRej  byte = 7
	CodeProtoRej byte = 8
	CodeEchoReq  byte = 9
	CodeEchoRep  byte = 10
	CodeResetReq byte = 14
	CodeResetAck byte = 15
)

type Option struct {
	Type byte
	Data []byte
}

func ParseOptions(b []byte) ([]Option, error) {
	var opts []Option
	off := 0
	for off < len(b) {
		if off+2 > len(b) {
			return nil, fmt.Errorf("truncated PPP option header")
		}
		typ := b[off]
		length := int(b[off+1])
		if length < 2 || off+length > len(b) {
			return nil, fmt.Errorf("invalid PPP option length %d", length)
		}
		data := make([]byte, length-2)
		copy(data, b[off+2:off+length])
		opts = append(opts, Option{Type: typ, Data: data})
		off += length
	}
	return opts, nil
}

func EncodeOptions(opts []Option) []byte {
	total := 0
	for _, o := range opts {
		total += 2 + len(o.Data)
	}
	out := make([]byte, total)
	off := 0
	for _, o := range opts {
		out[off] = o.Type
		out[off+1] = byte(2 + len(o.Data))
		copy(out[off+2:], o.Data)
		off += 2 + len(o.Data)
	}
	return out
}

func buildCP(code, id byte, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = code
	out[1] = id
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	copy(out[4:], payload)
	return out
}

// FSM implements RFC 1661 option negotiation for LCP, CCP, and IPCP.
type FSM struct {
	name    string
	proto   uint16
	send    func(proto uint16, pkt []byte) error
	logf    func(string, ...any)
	onOpen  func()
	onClose func()

	buildReq func() []Option
	handleReq func(opts []Option) (ack []Option, nak []Option, rej []Option)
	handleNak func(opts []Option)
	handleRej func(opts []Option)
	handleExt func(code, id byte, data []byte) bool

	mu         sync.Mutex
	started    bool
	opened     bool
	ackRcvd    bool
	ackSent    bool
	nextID     byte
	lastReqID  byte
	retries    int
	stopTimer  chan struct{}
	timerRunning bool
}

func NewFSM(
	name string,
	proto uint16,
	send func(uint16, []byte) error,
	logf func(string, ...any),
	buildReq func() []Option,
	handleReq func([]Option) ([]Option, []Option, []Option),
	handleNak func([]Option),
	handleRej func([]Option),
) *FSM {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &FSM{
		name:      name,
		proto:     proto,
		send:      send,
		logf:      logf,
		nextID:    1,
		buildReq:  buildReq,
		handleReq: handleReq,
		handleNak: handleNak,
		handleRej: handleRej,
	}
}

func (f *FSM) SetCallbacks(onOpen, onClose func()) {
	f.mu.Lock()
	f.onOpen = onOpen
	f.onClose = onClose
	f.mu.Unlock()
}

func (f *FSM) SetExtHandler(fn func(code, id byte, data []byte) bool) {
	f.mu.Lock()
	f.handleExt = fn
	f.mu.Unlock()
}

func (f *FSM) Start() {
	f.mu.Lock()
	if f.started {
		f.mu.Unlock()
		return
	}
	f.started = true
	f.opened = false
	f.retries = 0
	f.sendConfReqLocked()
	f.startTimerLocked()
	f.mu.Unlock()
}

func (f *FSM) Stop() {
	f.mu.Lock()
	f.started = false
	wasOpen := f.opened
	f.opened = false
	f.ackRcvd = false
	f.ackSent = false
	if f.timerRunning && f.stopTimer != nil {
		close(f.stopTimer)
		f.timerRunning = false
	}
	onClose := f.onClose
	f.mu.Unlock()
	if wasOpen && onClose != nil {
		onClose()
	}
}

func (f *FSM) SendTerminate() {
	f.mu.Lock()
	id := f.nextID
	f.nextID++
	f.mu.Unlock()
	_ = f.send(f.proto, buildCP(CodeTermReq, id, nil))
}

func (f *FSM) SendExt(code, id byte, data []byte) error {
	return f.send(f.proto, buildCP(code, id, data))
}

func (f *FSM) NextID() byte {
	f.mu.Lock()
	id := f.nextID
	f.nextID++
	f.mu.Unlock()
	return id
}

func (f *FSM) sendConfReqLocked() {
	opts := f.buildReq()
	id := f.nextID
	f.nextID++
	f.lastReqID = id
	pkt := buildCP(CodeConfReq, id, EncodeOptions(opts))
	_ = f.send(f.proto, pkt)
}

func (f *FSM) startTimerLocked() {
	if f.timerRunning {
		return
	}
	stopCh := make(chan struct{})
	f.stopTimer = stopCh
	f.timerRunning = true
	go func() {
		ticker := time.NewTicker(3 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				f.mu.Lock()
				if !f.started || f.ackRcvd {
					if f.timerRunning && f.stopTimer == stopCh {
						f.timerRunning = false
					}
					f.mu.Unlock()
					return
				}
				f.retries++
				if f.retries > 10 {
					f.started = false
					f.timerRunning = false
					onClose := f.onClose
					f.mu.Unlock()
					f.logf("%s: ConfReq max retries exceeded", f.name)
					if onClose != nil {
						onClose()
					}
					return
				}
				f.sendConfReqLocked()
				f.mu.Unlock()
			}
		}
	}()
}

func (f *FSM) HandlePacket(pkt []byte) {
	if len(pkt) < 4 {
		return
	}
	code := pkt[0]
	id := pkt[1]
	length := int(binary.BigEndian.Uint16(pkt[2:4]))
	if length < 4 || length > len(pkt) {
		return
	}
	data := pkt[4:length]

	switch code {
	case CodeConfReq:
		opts, err := ParseOptions(data)
		if err != nil {
			f.logf("%s: bad ConfReq options: %v", f.name, err)
			return
		}
		f.mu.Lock()
		ack, nak, rej := f.handleReq(opts)
		if len(rej) > 0 {
			f.ackSent = false
			f.mu.Unlock()
			_ = f.send(f.proto, buildCP(CodeConfRej, id, EncodeOptions(rej)))
			return
		}
		if len(nak) > 0 {
			f.ackSent = false
			f.mu.Unlock()
			_ = f.send(f.proto, buildCP(CodeConfNak, id, EncodeOptions(nak)))
			return
		}
		_ = ack
		// Ack all accepted options (send exact raw data back per RFC 1661)
		_ = f.send(f.proto, buildCP(CodeConfAck, id, data))
		f.ackSent = true
		openedNow := f.checkOpenLocked()
		onOpen := f.onOpen
		f.mu.Unlock()
		if openedNow && onOpen != nil {
			onOpen()
		}

	case CodeConfAck:
		f.mu.Lock()
		if !f.started || id != f.lastReqID {
			f.mu.Unlock()
			return
		}
		f.ackRcvd = true
		if f.timerRunning && f.stopTimer != nil {
			close(f.stopTimer)
			f.timerRunning = false
		}
		openedNow := f.checkOpenLocked()
		onOpen := f.onOpen
		f.mu.Unlock()
		if openedNow && onOpen != nil {
			onOpen()
		}

	case CodeConfNak:
		opts, err := ParseOptions(data)
		if err != nil {
			return
		}
		f.mu.Lock()
		if !f.started || id != f.lastReqID {
			f.mu.Unlock()
			return
		}
		if f.handleNak != nil {
			f.handleNak(opts)
		}
		f.retries = 0
		f.sendConfReqLocked()
		f.mu.Unlock()

	case CodeConfRej:
		opts, err := ParseOptions(data)
		if err != nil {
			return
		}
		f.mu.Lock()
		if !f.started || id != f.lastReqID {
			f.mu.Unlock()
			return
		}
		if f.handleRej != nil {
			f.handleRej(opts)
		}
		f.retries = 0
		f.sendConfReqLocked()
		f.mu.Unlock()

	case CodeTermReq:
		_ = f.send(f.proto, buildCP(CodeTermAck, id, nil))
		f.Stop()

	case CodeTermAck:
		f.Stop()

	default:
		f.mu.Lock()
		ext := f.handleExt
		f.mu.Unlock()
		if ext != nil && ext(code, id, data) {
			return
		}
		// Unknown code: Code-Reject
		_ = f.send(f.proto, buildCP(CodeCodeRej, f.NextID(), pkt[:length]))
	}
}

func (f *FSM) checkOpenLocked() bool {
	if !f.opened && f.started && f.ackRcvd && f.ackSent {
		f.opened = true
		return true
	}
	return false
}
