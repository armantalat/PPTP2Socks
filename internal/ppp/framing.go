package ppp

import (
	"encoding/binary"
	"fmt"
)

const (
	ProtoIP   uint16 = 0x0021
	ProtoMPPE uint16 = 0x00FD
	ProtoIPCP uint16 = 0x8021
	ProtoCCP  uint16 = 0x80FD
	ProtoLCP  uint16 = 0xC021
	ProtoPAP  uint16 = 0xC023
	ProtoCHAP uint16 = 0xC223
)

// EncodeFrame prepends the standard PPP address/control (FF 03) and 2-byte protocol.
func EncodeFrame(proto uint16, payload []byte) []byte {
	out := make([]byte, 4+len(payload))
	out[0] = 0xFF
	out[1] = 0x03
	binary.BigEndian.PutUint16(out[2:4], proto)
	copy(out[4:], payload)
	return out
}

// DecodeFrame parses a PPP frame, handling optional ACFC (FF 03 omitted)
// and optional PFC (1-byte protocol with LSB set).
func DecodeFrame(frame []byte) (proto uint16, payload []byte, err error) {
	if len(frame) < 2 {
		return 0, nil, fmt.Errorf("ppp frame too short: %d", len(frame))
	}
	off := 0
	if frame[0] == 0xFF && frame[1] == 0x03 {
		off = 2
	}
	if off >= len(frame) {
		return 0, nil, fmt.Errorf("ppp frame missing protocol")
	}
	if frame[off]&0x01 != 0 {
		// 1-byte compressed protocol (PFC)
		proto = uint16(frame[off])
		off++
	} else {
		if off+2 > len(frame) {
			return 0, nil, fmt.Errorf("ppp frame truncated protocol")
		}
		proto = binary.BigEndian.Uint16(frame[off : off+2])
		off += 2
	}
	return proto, frame[off:], nil
}
