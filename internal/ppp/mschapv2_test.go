package ppp

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex decode %q: %v", s, err)
	}
	return b
}

// RFC 2759 Â§9.2 test vectors
func TestMSCHAPv2RFC2759Vectors(t *testing.T) {
	user := "User"
	pass := "clientPass"
	var authCh, peerCh [16]byte
	copy(authCh[:], mustHex(t, "5B5D7C7D7B3F2F3E3C2C602132262628"))
	copy(peerCh[:], mustHex(t, "21402324255E262A28295F2B3A337C7E"))

	ch := ChallengeHash(peerCh, authCh, user)
	if !bytes.Equal(ch[:], mustHex(t, "D02E4386BCE91226")) {
		t.Fatalf("Challenge mismatch: got %x", ch)
	}

	pwHash := NtPasswordHash(pass)
	if !bytes.Equal(pwHash[:], mustHex(t, "44EBBA8D5312B8D611474411F56989AE")) {
		t.Fatalf("PasswordHash mismatch: got %x", pwHash)
	}

	ntResp := GenerateNTResponse(authCh, peerCh, user, pass)
	if !bytes.Equal(ntResp[:], mustHex(t, "82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF")) {
		t.Fatalf("NT-Response mismatch: got %x", ntResp)
	}

	pwHashHash := HashNtPasswordHash(pwHash)
	if !bytes.Equal(pwHashHash[:], mustHex(t, "41C00C584BD2D91C4017A2A12FA59F3F")) {
		t.Fatalf("PasswordHashHash mismatch: got %x", pwHashHash)
	}

	authResp := GenerateAuthenticatorResponse(pass, ntResp, peerCh, authCh, user)
	want := "S=407A5589115FD0D6209F510FE9C04566932CDA56"
	if authResp != want {
		t.Fatalf("AuthenticatorResponse mismatch: got %q want %q", authResp, want)
	}
}

func TestFramingPFCACFC(t *testing.T) {
	// Standard FF 03 + 2-byte proto
	f1 := EncodeFrame(ProtoIP, []byte{1, 2, 3})
	p, d, err := DecodeFrame(f1)
	if err != nil || p != ProtoIP || !bytes.Equal(d, []byte{1, 2, 3}) {
		t.Fatalf("standard decode failed: p=0x%x d=%x err=%v", p, d, err)
	}

	// ACFC (FF 03 omitted)
	p, d, err = DecodeFrame([]byte{0x00, 0x21, 9, 8})
	if err != nil || p != ProtoIP || !bytes.Equal(d, []byte{9, 8}) {
		t.Fatalf("ACFC decode failed: p=0x%x d=%x err=%v", p, d, err)
	}

	// ACFC + PFC (1-byte protocol 0x21)
	p, d, err = DecodeFrame([]byte{0x21, 4, 5})
	if err != nil || p != ProtoIP || !bytes.Equal(d, []byte{4, 5}) {
		t.Fatalf("ACFC+PFC decode failed: p=0x%x d=%x err=%v", p, d, err)
	}

	// FF 03 + PFC
	p, d, err = DecodeFrame([]byte{0xFF, 0x03, 0xFD, 0xAA, 0xBB})
	if err != nil || p != ProtoMPPE || !bytes.Equal(d, []byte{0xAA, 0xBB}) {
		t.Fatalf("FF03+PFC decode failed: p=0x%x d=%x err=%v", p, d, err)
	}
}
