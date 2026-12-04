package ppp

import (
	"bytes"
	"crypto/rc4"
	"testing"
)

// RFC 3079 Â§3.5.3 128-bit test vectors
func TestMPPERFC3079Vectors(t *testing.T) {
	var pwHashHash [16]byte
	var ntResp [24]byte
	copy(pwHashHash[:], mustHex(t, "41C00C584BD2D91C4017A2A12FA59F3F"))
	copy(ntResp[:], mustHex(t, "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"))

	masterKey := GetMasterKey(pwHashHash, ntResp)
	if !bytes.Equal(masterKey[:], mustHex(t, "FDECE3717A8C838CB388E527AE3CDD31")) {
		t.Fatalf("MasterKey mismatch: got %x", masterKey)
	}

	// RFC 3079 Â§3.3 / Â§3.5.3 derives the server's send start key (IsSend=true, IsServer=true),
	// which equals the client's receive start key (IsSend=false, IsServer=false).
	sendStart128 := GetAsymmetricStartKey(masterKey, 16, true, true)
	if !bytes.Equal(sendStart128, mustHex(t, "8B7CDC149B993A1BA118CB153F56DCCB")) {
		t.Fatalf("SendStartKey128 mismatch: got %x", sendStart128)
	}
	clientRecv128 := GetAsymmetricStartKey(masterKey, 16, false, false)
	if !bytes.Equal(clientRecv128, sendStart128) {
		t.Fatalf("clientRecv128 != serverSend128: %x vs %x", clientRecv128, sendStart128)
	}

	sendSess128 := GetNewKeyFromSHA(sendStart128, sendStart128)
	if !bytes.Equal(sendSess128, mustHex(t, "405CB2247A7956E6E211007AE27B22D4")) {
		t.Fatalf("SendSessionKey128 mismatch: got %x", sendSess128)
	}

	c, err := rc4.NewCipher(sendSess128)
	if err != nil {
		t.Fatal(err)
	}
	cipherText := make([]byte, len("test message"))
	c.XORKeyStream(cipherText, []byte("test message"))
	if !bytes.Equal(cipherText, mustHex(t, "81848317DF68846272FB5ABE")) {
		t.Fatalf("RFC 3079 sample cipher mismatch: got %x", cipherText)
	}
}

func TestMPPERoundTripStatelessAndDropped(t *testing.T) {
	var pwHashHash [16]byte
	var ntResp [24]byte
	copy(pwHashHash[:], mustHex(t, "41C00C584BD2D91C4017A2A12FA59F3F"))
	copy(ntResp[:], mustHex(t, "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"))
	master := GetMasterKey(pwHashHash, ntResp)

	clientSendStart := GetAsymmetricStartKey(master, 16, true, false)
	serverRecvStart := GetAsymmetricStartKey(master, 16, false, true)
	if !bytes.Equal(clientSendStart, serverRecvStart) {
		t.Fatalf("mirrored keys differ: %x vs %x", clientSendStart, serverRecvStart)
	}

	tx, err := NewMPPEState(clientSendStart, false)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewMPPEState(serverRecvStart, false)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 300; i++ {
		plain := []byte{0x45, 0x00, 0x00, 0x20, byte(i), byte(i >> 8)}
		enc, err := tx.Encrypt(ProtoIP, plain)
		if err != nil {
			t.Fatalf("encrypt %d: %v", i, err)
		}
		// Simulate dropping packets 5, 6, 7 and 255
		if i == 5 || i == 6 || i == 7 || i == 255 {
			continue
		}
		proto, dec, resetReq, err := rx.Decrypt(enc)
		if err != nil || resetReq {
			t.Fatalf("decrypt %d: err=%v reset=%v", i, err, resetReq)
		}
		if proto != ProtoIP || !bytes.Equal(dec, plain) {
			t.Fatalf("mismatch at %d: proto=0x%x dec=%x want=%x", i, proto, dec, plain)
		}
	}
}

func TestMPPERoundTripStateful(t *testing.T) {
	var master [16]byte
	copy(master[:], mustHex(t, "FDECE3717A8C838CB388E527AE3CDD31"))
	cSend := GetAsymmetricStartKey(master, 16, true, false)
	sRecv := GetAsymmetricStartKey(master, 16, false, true)

	tx, err := NewMPPEState(cSend, true)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewMPPEState(sRecv, true)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 600; i++ {
		plain := []byte{0x45, 0x00, byte(i), byte(i * 3)}
		enc, err := tx.Encrypt(ProtoIP, plain)
		if err != nil {
			t.Fatalf("encrypt %d: %v", i, err)
		}
		// Simulate packet loss at i=100; next packet dropped until Reset()
		if i == 100 {
			continue
		}
		proto, dec, resetReq, err := rx.Decrypt(enc)
		if i == 101 {
			if !resetReq || err != ErrMPPEPacketLoss {
				t.Fatalf("expected packet loss + resetReq at 101, got err=%v reset=%v", err, resetReq)
			}
			tx.Reset()
			continue
		}
		if err != nil {
			t.Fatalf("decrypt %d failed: %v", i, err)
		}
		if proto != ProtoIP || !bytes.Equal(dec, plain) {
			t.Fatalf("mismatch at %d", i)
		}
	}
}
