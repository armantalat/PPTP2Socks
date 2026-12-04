package ppp

import (
	"crypto/rc4"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
)

const (
	mppeBitFlushed   byte = 0x80 // MPPE_BIT_A
	mppeBitEncrypted byte = 0x10 // MPPE_BIT_D
	mppeCcountSpace       = 0x1000
	mppeSanityMax         = 1600
)

var (
	ErrMPPEPacketLoss = errors.New("mppe: stateful packet loss")
	ErrMPPEFatal      = errors.New("mppe: too many sanity errors")

	shaPad1 [40]byte
	shaPad2 = func() [40]byte {
		var b [40]byte
		for i := range b {
			b[i] = 0xf2
		}
		return b
	}()

	mppeMagic1 = [27]byte{
		0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x74,
		0x68, 0x65, 0x20, 0x4d, 0x50, 0x50, 0x45, 0x20, 0x4d,
		0x61, 0x73, 0x74, 0x65, 0x72, 0x20, 0x4b, 0x65, 0x79,
	}
	mppeMagic2 = [84]byte{
		0x4f, 0x6e, 0x20, 0x74, 0x68, 0x65, 0x20, 0x63, 0x6c, 0x69,
		0x65, 0x6e, 0x74, 0x20, 0x73, 0x69, 0x64, 0x65, 0x2c, 0x20,
		0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x74, 0x68,
		0x65, 0x20, 0x73, 0x65, 0x6e, 0x64, 0x20, 0x6b, 0x65, 0x79,
		0x3b, 0x20, 0x6f, 0x6e, 0x20, 0x74, 0x68, 0x65, 0x20, 0x73,
		0x65, 0x72, 0x76, 0x65, 0x72, 0x20, 0x73, 0x69, 0x64, 0x65,
		0x2c, 0x20, 0x69, 0x74, 0x20, 0x69, 0x73, 0x20, 0x74, 0x68,
		0x65, 0x20, 0x72, 0x65, 0x63, 0x65, 0x69, 0x76, 0x65, 0x20,
		0x6b, 0x65, 0x79, 0x2e,
	}
	mppeMagic3 = [84]byte{
		0x4f, 0x6e, 0x20, 0x74, 0x68, 0x65, 0x20, 0x63, 0x6c, 0x69,
		0x65, 0x6e, 0x74, 0x20, 0x73, 0x69, 0x64, 0x65, 0x2c, 0x20,
		0x74, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x74, 0x68,
		0x65, 0x20, 0x72, 0x65, 0x63, 0x65, 0x69, 0x76, 0x65, 0x20,
		0x6b, 0x65, 0x79, 0x3b, 0x20, 0x6f, 0x6e, 0x20, 0x74, 0x68,
		0x65, 0x20, 0x73, 0x65, 0x72, 0x76, 0x65, 0x72, 0x20, 0x73,
		0x69, 0x64, 0x65, 0x2c, 0x20, 0x69, 0x74, 0x20, 0x69, 0x73,
		0x20, 0x74, 0x68, 0x65, 0x20, 0x73, 0x65, 0x6e, 0x64, 0x20,
		0x6b, 0x65, 0x79, 0x2e,
	}
)

// GetMasterKey implements RFC 3079 Â§3.4 GetMasterKey().
func GetMasterKey(pwHashHash [16]byte, ntResponse [24]byte) [16]byte {
	h := sha1.New()
	_, _ = h.Write(pwHashHash[:])
	_, _ = h.Write(ntResponse[:])
	_, _ = h.Write(mppeMagic1[:])
	digest := h.Sum(nil)
	var out [16]byte
	copy(out[:], digest[:16])
	return out
}

// GetAsymmetricStartKey implements RFC 3079 Â§3.4 GetAsymetricStartKey().
func GetAsymmetricStartKey(masterKey [16]byte, keyLen int, isSend, isServer bool) []byte {
	var s []byte
	if isSend {
		if isServer {
			s = mppeMagic3[:]
		} else {
			s = mppeMagic2[:]
		}
	} else {
		if isServer {
			s = mppeMagic2[:]
		} else {
			s = mppeMagic3[:]
		}
	}
	h := sha1.New()
	_, _ = h.Write(masterKey[:])
	_, _ = h.Write(shaPad1[:])
	_, _ = h.Write(s)
	_, _ = h.Write(shaPad2[:])
	digest := h.Sum(nil)
	out := make([]byte, keyLen)
	copy(out, digest[:keyLen])
	return out
}

// GetNewKeyFromSHA implements RFC 3079 Â§2.4 Get_Key() / GetNewKeyFromSHA().
func GetNewKeyFromSHA(masterKey, currentSessionKey []byte) []byte {
	h := sha1.New()
	_, _ = h.Write(masterKey)
	_, _ = h.Write(shaPad1[:])
	_, _ = h.Write(currentSessionKey)
	_, _ = h.Write(shaPad2[:])
	digest := h.Sum(nil)
	out := make([]byte, len(masterKey))
	copy(out, digest[:len(masterKey)])
	return out
}

// MPPEState implements Linux drivers/net/ppp/ppp_mppe.c for MPPE-128.
type MPPEState struct {
	mu           sync.Mutex
	masterKey    [16]byte
	sessionKey   [16]byte
	keylen       int
	rc4          *rc4.Cipher
	bits         byte
	ccount       uint16
	stateful     bool
	discard      bool
	sanityErrors int
}

// NewMPPEState initializes an MPPE-128 compressor or decompressor from a 16-byte start key.
func NewMPPEState(startKey []byte, stateful bool) (*MPPEState, error) {
	if len(startKey) != 16 {
		return nil, fmt.Errorf("mppe: expected 16-byte start key, got %d", len(startKey))
	}
	s := &MPPEState{
		keylen:   16,
		stateful: stateful,
		ccount:   mppeCcountSpace - 1, // 4095
		bits:     mppeBitEncrypted,
	}
	copy(s.masterKey[:], startKey)
	copy(s.sessionKey[:], startKey)
	s.rekey(true)
	return s, nil
}

func (s *MPPEState) getNewKeyFromSHA() [sha1.Size]byte {
	h := sha1.New()
	_, _ = h.Write(s.masterKey[:s.keylen])
	_, _ = h.Write(shaPad1[:])
	_, _ = h.Write(s.sessionKey[:s.keylen])
	_, _ = h.Write(shaPad2[:])
	var digest [sha1.Size]byte
	copy(digest[:], h.Sum(nil))
	return digest
}

func (s *MPPEState) rekey(initialKey bool) {
	digest := s.getNewKeyFromSHA()
	if !initialKey {
		c, err := rc4.NewCipher(digest[:s.keylen])
		if err != nil {
			panic(err)
		}
		var newKey [16]byte
		c.XORKeyStream(newKey[:s.keylen], digest[:s.keylen])
		copy(s.sessionKey[:s.keylen], newKey[:s.keylen])
	} else {
		copy(s.sessionKey[:s.keylen], digest[:s.keylen])
	}
	c, err := rc4.NewCipher(s.sessionKey[:s.keylen])
	if err != nil {
		panic(err)
	}
	s.rc4 = c
}

// Reset marks the compressor to rekey and set FLUSHED on the next transmit packet
// (called when receiving a CCP Reset-Request).
func (s *MPPEState) Reset() {
	s.mu.Lock()
	s.bits |= mppeBitFlushed
	s.mu.Unlock()
}

// Encrypt encrypts (proto, payload) and returns the MPPE payload for a 0x00FD PPP frame.
func (s *MPPEState) Encrypt(proto uint16, payload []byte) ([]byte, error) {
	if proto < 0x0021 || proto > 0x00fa {
		return nil, fmt.Errorf("mppe: protocol 0x%04x out of range", proto)
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.ccount = (s.ccount + 1) % mppeCcountSpace
	if !s.stateful || (s.ccount&0xff) == 0xff || (s.bits&mppeBitFlushed) != 0 {
		s.rekey(false)
		s.bits |= mppeBitFlushed
	}

	out := make([]byte, 2+2+len(payload))
	binary.BigEndian.PutUint16(out[0:2], s.ccount)
	out[0] |= s.bits
	s.bits &^= mppeBitFlushed

	plain := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(plain[0:2], proto)
	copy(plain[2:], payload)
	s.rc4.XORKeyStream(out[2:], plain)
	return out, nil
}

// Decrypt decrypts an MPPE payload (after the 0x00FD PPP protocol field).
// If resetReq is true, the caller should send a CCP Reset-Request.
func (s *MPPEState) Decrypt(mppePayload []byte) (proto uint16, payload []byte, resetReq bool, err error) {
	if len(mppePayload) <= 2 {
		return 0, nil, false, fmt.Errorf("mppe: short packet (%d)", len(mppePayload))
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	bits := mppePayload[0] & 0xf0
	flushed := (bits & mppeBitFlushed) != 0
	ccount := (uint16(mppePayload[0]&0x0f) << 8) | uint16(mppePayload[1])

	if (bits & mppeBitEncrypted) == 0 {
		s.sanityErrors += 100
		return 0, nil, false, s.sanityErr("ENCRYPTED bit not set")
	}
	if !s.stateful && !flushed {
		s.sanityErrors += 100
		return 0, nil, false, s.sanityErr("FLUSHED bit not set in stateless mode")
	}
	if s.stateful && (ccount&0xff) == 0xff && !flushed {
		s.sanityErrors += 100
		return 0, nil, false, s.sanityErr("FLUSHED bit not set on flag packet")
	}

	if !s.stateful {
		if ((ccount - s.ccount) % mppeCcountSpace) > mppeCcountSpace/2 {
			s.sanityErrors++
			return 0, nil, false, s.sanityErr("late packet in stateless mode")
		}
		for s.ccount != ccount {
			s.rekey(false)
			s.ccount = (s.ccount + 1) % mppeCcountSpace
		}
	} else {
		if !s.discard {
			s.ccount = (s.ccount + 1) % mppeCcountSpace
			if ccount != s.ccount {
				s.discard = true
				return 0, nil, true, ErrMPPEPacketLoss
			}
		} else {
			if !flushed {
				return 0, nil, false, ErrMPPEPacketLoss
			}
			for (ccount &^ 0xff) != (s.ccount &^ 0xff) {
				s.rekey(false)
				s.ccount = (s.ccount + 256) % mppeCcountSpace
			}
			s.discard = false
			s.ccount = ccount
		}
		if flushed {
			s.rekey(false)
		}
	}

	enc := mppePayload[2:]
	var first [1]byte
	s.rc4.XORKeyStream(first[:], enc[:1])

	if (first[0] & 0x01) != 0 {
		// PFC compressed 1-byte protocol
		proto = uint16(first[0])
		dec := make([]byte, len(enc)-1)
		s.rc4.XORKeyStream(dec, enc[1:])
		s.sanityErrors >>= 1
		return proto, dec, false, nil
	}
	if len(enc) < 2 {
		return 0, nil, false, fmt.Errorf("mppe: truncated decrypted protocol")
	}
	dec := make([]byte, len(enc)-1)
	s.rc4.XORKeyStream(dec, enc[1:])
	proto = (uint16(first[0]) << 8) | uint16(dec[0])
	s.sanityErrors >>= 1
	return proto, dec[1:], false, nil
}

func (s *MPPEState) sanityErr(reason string) error {
	if s.sanityErrors >= mppeSanityMax {
		return fmt.Errorf("%w: %s", ErrMPPEFatal, reason)
	}
	return fmt.Errorf("mppe: %s", reason)
}
