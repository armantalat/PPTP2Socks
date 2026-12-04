package pptp

import (
	"bytes"
	"testing"
)

func TestGREEncodeDecode(t *testing.T) {
	payload := []byte{0xFF, 0x03, 0xC0, 0x21, 0x01, 0x02, 0x00, 0x04}
	pkt := EncodeGRE(0x1234, 7, true, 3, true, payload)
	if pkt[0] != 0x30 || pkt[1] != 0x81 {
		t.Fatalf("unexpected flags/ver: %x %x", pkt[0], pkt[1])
	}
	hdr, err := DecodeGRE(pkt)
	if err != nil {
		t.Fatalf("DecodeGRE failed: %v", err)
	}
	if !hdr.HasSeq || !hdr.HasAck || hdr.CallID != 0x1234 || hdr.Seq != 7 || hdr.Ack != 3 {
		t.Fatalf("unexpected header: %+v", hdr)
	}
	if !bytes.Equal(hdr.Payload, payload) {
		t.Fatalf("payload mismatch: got %x want %x", hdr.Payload, payload)
	}

	ackOnly := EncodeGRE(0x55AA, 0, false, 99, true, nil)
	if ackOnly[0] != 0x20 || ackOnly[1] != 0x81 || len(ackOnly) != 12 {
		t.Fatalf("unexpected ack-only packet: len=%d bytes=%x", len(ackOnly), ackOnly)
	}
	ahdr, err := DecodeGRE(ackOnly)
	if err != nil {
		t.Fatalf("DecodeGRE ack-only failed: %v", err)
	}
	if ahdr.HasSeq || !ahdr.HasAck || ahdr.CallID != 0x55AA || ahdr.Ack != 99 || len(ahdr.Payload) != 0 {
		t.Fatalf("unexpected ack-only header: %+v", ahdr)
	}
}
