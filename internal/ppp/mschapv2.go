package ppp

import (
	"crypto/des"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// StripDomain removes a leading "DOMAIN\" prefix if present.
func StripDomain(user string) string {
	if i := strings.IndexByte(user, '\\'); i >= 0 {
		return user[i+1:]
	}
	return user
}

// NtPasswordHash computes MD4(UTF-16LE(password)) per RFC 2759 Â§8.3.
func NtPasswordHash(password string) [16]byte {
	u := utf16.Encode([]rune(password))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		b[2*i] = byte(v)
		b[2*i+1] = byte(v >> 8)
	}
	h := md4.New()
	_, _ = h.Write(b)
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HashNtPasswordHash computes MD4(passwordHash) per RFC 2759 Â§8.4.
func HashNtPasswordHash(pwHash [16]byte) [16]byte {
	h := md4.New()
	_, _ = h.Write(pwHash[:])
	var out [16]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ChallengeHash computes the 8-byte challenge per RFC 2759 Â§8.2.
func ChallengeHash(peerChallenge, authChallenge [16]byte, username string) [8]byte {
	user := StripDomain(username)
	h := sha1.New()
	_, _ = h.Write(peerChallenge[:])
	_, _ = h.Write(authChallenge[:])
	_, _ = h.Write([]byte(user))
	sum := h.Sum(nil)
	var out [8]byte
	copy(out[:], sum[:8])
	return out
}

func expandDESKey(k7 []byte) []byte {
	var k8 [8]byte
	k8[0] = k7[0] & 0xfe
	k8[1] = ((k7[0] << 7) | (k7[1] >> 1)) & 0xfe
	k8[2] = ((k7[1] << 6) | (k7[2] >> 2)) & 0xfe
	k8[3] = ((k7[2] << 5) | (k7[3] >> 3)) & 0xfe
	k8[4] = ((k7[3] << 4) | (k7[4] >> 4)) & 0xfe
	k8[5] = ((k7[4] << 3) | (k7[5] >> 5)) & 0xfe
	k8[6] = ((k7[5] << 2) | (k7[6] >> 6)) & 0xfe
	k8[7] = (k7[6] << 1) & 0xfe
	for i := range k8 {
		// odd parity in bit 0
		b := k8[i]
		ones := 0
		for bit := 1; bit < 8; bit++ {
			if b&(1<<bit) != 0 {
				ones++
			}
		}
		if ones%2 == 0 {
			k8[i] |= 1
		}
	}
	return k8[:]
}

func desEncrypt(clear [8]byte, k7 []byte) [8]byte {
	blk, err := des.NewCipher(expandDESKey(k7))
	if err != nil {
		panic(err)
	}
	var out [8]byte
	blk.Encrypt(out[:], clear[:])
	return out
}

// ChallengeResponse computes the 24-byte NT-Response per RFC 2759 Â§8.5.
func ChallengeResponse(challenge [8]byte, pwHash [16]byte) [24]byte {
	var z [21]byte
	copy(z[:16], pwHash[:])
	var resp [24]byte
	c1 := desEncrypt(challenge, z[0:7])
	c2 := desEncrypt(challenge, z[7:14])
	c3 := desEncrypt(challenge, z[14:21])
	copy(resp[0:8], c1[:])
	copy(resp[8:16], c2[:])
	copy(resp[16:24], c3[:])
	return resp
}

// GenerateNTResponse computes NT-Response per RFC 2759 Â§8.1.
func GenerateNTResponse(authChallenge, peerChallenge [16]byte, username, password string) [24]byte {
	ch := ChallengeHash(peerChallenge, authChallenge, username)
	pwHash := NtPasswordHash(password)
	return ChallengeResponse(ch, pwHash)
}

var (
	mschapMagic1 = []byte("Magic server to client signing constant")
	mschapMagic2 = []byte("Pad to make it do more than one iteration")
)

// GenerateAuthenticatorResponse produces the "S=<40-hex>" string per RFC 2759 Â§8.7.
func GenerateAuthenticatorResponse(password string, ntResponse [24]byte, peerChallenge, authChallenge [16]byte, username string) string {
	pwHash := NtPasswordHash(password)
	pwHashHash := HashNtPasswordHash(pwHash)

	h := sha1.New()
	_, _ = h.Write(pwHashHash[:])
	_, _ = h.Write(ntResponse[:])
	_, _ = h.Write(mschapMagic1)
	digest := h.Sum(nil)

	ch := ChallengeHash(peerChallenge, authChallenge, username)
	h2 := sha1.New()
	_, _ = h2.Write(digest)
	_, _ = h2.Write(ch[:])
	_, _ = h2.Write(mschapMagic2)
	digest2 := h2.Sum(nil)

	return fmt.Sprintf("S=%s", strings.ToUpper(hex.EncodeToString(digest2)))
}
