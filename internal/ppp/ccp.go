package ppp

import (
	"encoding/binary"
	"fmt"
	"sync"
)

const (
	mppeOptH uint32 = 0x01000000 // stateless
	mppeOptS uint32 = 0x00000040 // 128-bit
	mppeOptM uint32 = 0x00000080 // 56-bit
	mppeOptL uint32 = 0x00000020 // 40-bit
	mppeOptC uint32 = 0x00000001 // MPPC
)

type CCP struct {
	fsm       *FSM
	ourFlags  uint32
	peerFlags uint32
	masterKey [16]byte
	hasKey    bool
	logf      func(string, ...any)

	mu     sync.Mutex
	txMPPE *MPPEState
	rxMPPE *MPPEState
	opened bool

	onReject func(error)
}

func NewCCP(send func(uint16, []byte) error, logf func(string, ...any)) *CCP {
	c := &CCP{
		ourFlags: mppeOptH | mppeOptS,
		logf:     logf,
	}
	c.fsm = NewFSM("ccp", ProtoCCP, send, logf, c.buildReq, c.handleReq, c.handleNak, c.handleRej)
	c.fsm.SetExtHandler(c.handleExt)
	return c
}

func (c *CCP) SetMasterKey(masterKey [16]byte) {
	c.mu.Lock()
	c.masterKey = masterKey
	c.hasKey = true
	c.mu.Unlock()
}

func (c *CCP) buildReq() []Option {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, c.ourFlags)
	return []Option{{Type: 18, Data: b}}
}

func (c *CCP) handleReq(opts []Option) (ack, nak, rej []Option) {
	for _, o := range opts {
		if o.Type != 18 || len(o.Data) != 4 {
			rej = append(rej, o)
			continue
		}
		reqFlags := binary.BigEndian.Uint32(o.Data)
		bad := (reqFlags&(mppeOptC|mppeOptM|mppeOptL)) != 0 ||
			(reqFlags&mppeOptS) == 0 ||
			(reqFlags&^(mppeOptH|mppeOptS)) != 0
		if bad {
			want := (reqFlags & mppeOptH) | mppeOptS
			b := make([]byte, 4)
			binary.BigEndian.PutUint32(b, want)
			nak = append(nak, Option{Type: 18, Data: b})
		} else {
			c.mu.Lock()
			c.peerFlags = reqFlags
			c.mu.Unlock()
			ack = append(ack, o)
		}
	}
	return ack, nak, rej
}

func (c *CCP) handleNak(opts []Option) {
	for _, o := range opts {
		if o.Type == 18 && len(o.Data) == 4 {
			suggested := binary.BigEndian.Uint32(o.Data)
			if (suggested & mppeOptS) == 0 {
				if c.onReject != nil {
					c.onReject(fmt.Errorf("server does not offer MPPE-128 (flags=0x%08x)", suggested))
				}
				return
			}
			c.ourFlags = suggested & (mppeOptH | mppeOptS)
		}
	}
}

func (c *CCP) handleRej(opts []Option) {
	for _, o := range opts {
		if o.Type == 18 && c.onReject != nil {
			c.onReject(fmt.Errorf("server rejected MPPE option 18"))
		}
	}
}

func (c *CCP) handleExt(code, id byte, data []byte) bool {
	switch code {
	case CodeResetReq:
		c.mu.Lock()
		tx := c.txMPPE
		c.mu.Unlock()
		if tx != nil {
			tx.Reset()
		}
		_ = c.fsm.SendExt(CodeResetAck, id, nil)
		return true
	case CodeResetAck:
		return true
	}
	return false
}

func (c *CCP) InitMPPE() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.hasKey {
		return fmt.Errorf("ccp opened before MS-CHAPv2 master key available")
	}
	rxStateful := (c.ourFlags & mppeOptH) == 0
	txStateful := (c.peerFlags & mppeOptH) == 0

	sendStart := GetAsymmetricStartKey(c.masterKey, 16, true, false)
	recvStart := GetAsymmetricStartKey(c.masterKey, 16, false, false)

	var err error
	c.txMPPE, err = NewMPPEState(sendStart, txStateful)
	if err != nil {
		return err
	}
	c.rxMPPE, err = NewMPPEState(recvStart, rxStateful)
	if err != nil {
		return err
	}
	c.opened = true
	modeStr := func(st bool) string {
		if st {
			return "stateful"
		}
		return "stateless"
	}
	c.logf("ccp: MPPE-128 opened (tx=%s, rx=%s)", modeStr(txStateful), modeStr(rxStateful))
	return nil
}

func (c *CCP) IsOpen() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opened
}

func (c *CCP) Encrypt(proto uint16, payload []byte) ([]byte, error) {
	c.mu.Lock()
	tx := c.txMPPE
	opened := c.opened
	c.mu.Unlock()
	if !opened || tx == nil {
		return nil, fmt.Errorf("ccp: MPPE not open")
	}
	return tx.Encrypt(proto, payload)
}

func (c *CCP) Decrypt(mppePayload []byte) (proto uint16, payload []byte, err error) {
	c.mu.Lock()
	rx := c.rxMPPE
	opened := c.opened
	c.mu.Unlock()
	if !opened || rx == nil {
		return 0, nil, fmt.Errorf("ccp: MPPE not open")
	}
	proto, payload, resetReq, err := rx.Decrypt(mppePayload)
	if resetReq {
		_ = c.fsm.SendExt(CodeResetReq, c.fsm.NextID(), nil)
	}
	return proto, payload, err
}
