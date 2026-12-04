package pptp

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	pptpMagicCookie uint32 = 0x1A2B3C4D
	pptpControlType uint16 = 1

	msgSCCRQ    uint16 = 1
	msgSCCRP    uint16 = 2
	msgStopCCRQ uint16 = 3
	msgStopCCRP uint16 = 4
	msgEchoReq  uint16 = 5
	msgEchoRep  uint16 = 6
	msgOCRQ     uint16 = 7
	msgOCRP     uint16 = 8
	msgCCRQ     uint16 = 12
	msgCDN      uint16 = 13
	msgSLI      uint16 = 15
)

// Control represents a PPTP TCP 1723 control connection.
type Control struct {
	conn        net.Conn
	LocalCallID uint16
	PeerCallID  uint16

	writeMu sync.Mutex
	closed  chan struct{}
	once    sync.Once
	logf    func(string, ...any)
}

func randomCallID() uint16 {
	var b [2]byte
	for {
		_, _ = rand.Read(b[:])
		id := binary.BigEndian.Uint16(b[:])
		if id != 0 {
			return id
		}
	}
}

func DialControl(ctx context.Context, conn net.Conn, logf func(string, ...any)) (*Control, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	c := &Control{
		conn:        conn,
		LocalCallID: randomCallID(),
		closed:      make(chan struct{}),
		logf:        logf,
	}

	if err := c.handshake(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func (c *Control) handshake(ctx context.Context) error {
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.conn.SetDeadline(deadline)
	defer func() { _ = c.conn.SetDeadline(time.Time{}) }()

	if err := c.sendSCCRQ(); err != nil {
		return fmt.Errorf("send SCCRQ: %w", err)
	}
	pkt, msgType, err := c.readMsg()
	if err != nil {
		return fmt.Errorf("read SCCRP: %w", err)
	}
	if msgType != msgSCCRP || len(pkt) < 20 {
		return fmt.Errorf("expected SCCRP (2), got msgType=%d len=%d", msgType, len(pkt))
	}
	res := pkt[14]
	errCode := pkt[15]
	if res != 1 {
		return fmt.Errorf("SCCRP rejected: result=%d error=%d", res, errCode)
	}
	c.logf("pptp: SCCRP ok")

	if err := c.sendOCRQ(); err != nil {
		return fmt.Errorf("send OCRQ: %w", err)
	}
	for {
		pkt, msgType, err = c.readMsg()
		if err != nil {
			return fmt.Errorf("read OCRP: %w", err)
		}
		if msgType == msgEchoReq && len(pkt) >= 16 {
			id := binary.BigEndian.Uint32(pkt[12:16])
			_ = c.sendEchoReply(id)
			continue
		}
		if msgType == msgSLI {
			continue
		}
		break
	}
	if msgType != msgOCRP || len(pkt) < 24 {
		return fmt.Errorf("expected OCRP (8), got msgType=%d len=%d", msgType, len(pkt))
	}
	peerCallID := binary.BigEndian.Uint16(pkt[12:14])
	res = pkt[16]
	errCode = pkt[17]
	if res != 1 {
		return fmt.Errorf("OCRP rejected: result=%d error=%d", res, errCode)
	}
	c.PeerCallID = peerCallID
	c.logf("pptp: OCRP ok (local_call=%d peer_call=%d)", c.LocalCallID, c.PeerCallID)
	return nil
}

// Serve runs the control-connection read loop until the peer closes the call
// or the connection fails or ctx is canceled.
func (c *Control) Serve(ctx context.Context) error {
	errCh := make(chan error, 1)
	go func() {
		for {
			pkt, msgType, err := c.readMsg()
			if err != nil {
				errCh <- err
				return
			}
			switch msgType {
			case msgEchoReq:
				if len(pkt) >= 16 {
					id := binary.BigEndian.Uint32(pkt[12:16])
					if err := c.sendEchoReply(id); err != nil {
						errCh <- err
						return
					}
				}
			case msgEchoRep:
				// ignored
			case msgSLI:
				// ignored per plan
			case msgCDN:
				errCh <- fmt.Errorf("peer sent Call-Disconnect-Notify")
				return
			case msgStopCCRQ:
				_ = c.sendStopCCRP()
				errCh <- fmt.Errorf("peer sent Stop-Control-Connection-Request")
				return
			default:
				c.logf("pptp: ignoring control msgType=%d", msgType)
			}
		}
	}()

	select {
	case <-ctx.Done():
		c.Shutdown()
		return ctx.Err()
	case err := <-errCh:
		return err
	}
}

// Shutdown gracefully sends Call-Clear-Request and Stop-Control-Connection-Request.
func (c *Control) Shutdown() {
	c.once.Do(func() {
		_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		_ = c.sendCallClear()
		_ = c.sendStopCCRQ()
		_ = c.conn.Close()
		close(c.closed)
	})
}

func (c *Control) Close() error {
	var err error
	c.once.Do(func() {
		err = c.conn.Close()
		close(c.closed)
	})
	return err
}

func writeHeader(buf []byte, msgType uint16) {
	binary.BigEndian.PutUint16(buf[0:2], uint16(len(buf)))
	binary.BigEndian.PutUint16(buf[2:4], pptpControlType)
	binary.BigEndian.PutUint32(buf[4:8], pptpMagicCookie)
	binary.BigEndian.PutUint16(buf[8:10], msgType)
	binary.BigEndian.PutUint16(buf[10:12], 0)
}

func (c *Control) writePacket(buf []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_, err := c.conn.Write(buf)
	return err
}

func (c *Control) sendSCCRQ() error {
	var buf [156]byte
	writeHeader(buf[:], msgSCCRQ)
	binary.BigEndian.PutUint16(buf[12:14], 0x0100) // protocol version 1.0
	binary.BigEndian.PutUint32(buf[16:20], 3)      // framing capabilities
	binary.BigEndian.PutUint32(buf[20:24], 3)      // bearer capabilities
	binary.BigEndian.PutUint16(buf[24:26], 1)      // max channels
	binary.BigEndian.PutUint16(buf[26:28], 1)      // firmware revision
	copy(buf[28:92], "android")
	copy(buf[92:156], "sumsproxy")
	return c.writePacket(buf[:])
}

func (c *Control) sendOCRQ() error {
	var buf [168]byte
	writeHeader(buf[:], msgOCRQ)
	binary.BigEndian.PutUint16(buf[12:14], c.LocalCallID)
	binary.BigEndian.PutUint16(buf[14:16], 1)         // call serial number
	binary.BigEndian.PutUint32(buf[16:20], 300)       // min bps
	binary.BigEndian.PutUint32(buf[20:24], 100000000) // max bps
	binary.BigEndian.PutUint32(buf[24:28], 3)         // bearer type
	binary.BigEndian.PutUint32(buf[28:32], 3)         // framing type
	binary.BigEndian.PutUint16(buf[32:34], 64)        // recv window
	return c.writePacket(buf[:])
}

func (c *Control) sendEchoReply(id uint32) error {
	var buf [20]byte
	writeHeader(buf[:], msgEchoRep)
	binary.BigEndian.PutUint32(buf[12:16], id)
	buf[16] = 1 // Result: OK
	return c.writePacket(buf[:])
}

func (c *Control) sendCallClear() error {
	var buf [16]byte
	writeHeader(buf[:], msgCCRQ)
	binary.BigEndian.PutUint16(buf[12:14], c.LocalCallID)
	return c.writePacket(buf[:])
}

func (c *Control) sendStopCCRQ() error {
	var buf [16]byte
	writeHeader(buf[:], msgStopCCRQ)
	buf[12] = 1 // Reason: None
	return c.writePacket(buf[:])
}

func (c *Control) sendStopCCRP() error {
	var buf [16]byte
	writeHeader(buf[:], msgStopCCRP)
	buf[12] = 1 // Result: OK
	return c.writePacket(buf[:])
}

func (c *Control) readMsg() ([]byte, uint16, error) {
	var hdr [12]byte
	if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
		return nil, 0, err
	}
	length := binary.BigEndian.Uint16(hdr[0:2])
	ctrlType := binary.BigEndian.Uint16(hdr[2:4])
	magic := binary.BigEndian.Uint32(hdr[4:8])
	msgType := binary.BigEndian.Uint16(hdr[8:10])
	if magic != pptpMagicCookie || ctrlType != pptpControlType {
		return nil, 0, fmt.Errorf("invalid PPTP header: ctrl=%d magic=0x%x", ctrlType, magic)
	}
	if length < 12 || length > 4096 {
		return nil, 0, fmt.Errorf("invalid PPTP message length: %d", length)
	}
	pkt := make([]byte, length)
	copy(pkt[:12], hdr[:])
	if length > 12 {
		if _, err := io.ReadFull(c.conn, pkt[12:]); err != nil {
			return nil, 0, err
		}
	}
	return pkt, msgType, nil
}
