package ppp

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

type AuthError struct {
	Message string
}

func (e *AuthError) Error() string {
	return fmt.Sprintf("mschapv2 auth failed: %s", e.Message)
}

var ErrAuthFailed = errors.New("authentication failed")

type CHAP struct {
	username string
	password string
	send     func(uint16, []byte) error
	logf     func(string, ...any)

	onSuccess func(masterKey [16]byte)
	onFail    func(err error)

	expectedAuthResp string
	masterKey        [16]byte
	hasChallenge     bool
}

func NewCHAP(username, password string, send func(uint16, []byte) error, logf func(string, ...any)) *CHAP {
	return &CHAP{
		username: username,
		password: password,
		send:     send,
		logf:     logf,
	}
}

func (c *CHAP) HandlePacket(pkt []byte) {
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
	case 1: // Challenge
		if len(data) < 1 {
			return
		}
		valSize := int(data[0])
		if valSize != 16 || len(data) < 1+valSize {
			c.logf("chap: unexpected challenge value-size=%d", valSize)
			return
		}
		var authCh, peerCh [16]byte
		copy(authCh[:], data[1:17])
		_, _ = rand.Read(peerCh[:])

		ntResp := GenerateNTResponse(authCh, peerCh, c.username, c.password)
		pwHash := NtPasswordHash(c.password)
		pwHashHash := HashNtPasswordHash(pwHash)
		c.masterKey = GetMasterKey(pwHashHash, ntResp)
		c.expectedAuthResp = GenerateAuthenticatorResponse(c.password, ntResp, peerCh, authCh, c.username)
		c.hasChallenge = true

		// Value size 49: PeerChallenge(16) + 8 zero + NT-Response(24) + flags(1=0)
		nameBytes := []byte(c.username)
		respLen := 4 + 1 + 49 + len(nameBytes)
		out := make([]byte, respLen)
		out[0] = 2 // Response
		out[1] = id
		binary.BigEndian.PutUint16(out[2:4], uint16(respLen))
		out[4] = 49
		copy(out[5:21], peerCh[:])
		// out[21:29] = 0
		copy(out[29:53], ntResp[:])
		out[53] = 0 // flags
		copy(out[54:], nameBytes)
		_ = c.send(ProtoCHAP, out)

	case 3: // Success
		msg := strings.TrimSpace(string(data))
		if c.hasChallenge && c.expectedAuthResp != "" {
			if !strings.HasPrefix(strings.ToUpper(msg), c.expectedAuthResp) {
				c.logf("chap: warning: authenticator response mismatch (got %q, expected prefix %q)", msg, c.expectedAuthResp)
			}
		}
		c.logf("chap: MS-CHAPv2 authentication succeeded")
		if c.onSuccess != nil {
			c.onSuccess(c.masterKey)
		}

	case 4: // Failure
		msg := strings.TrimSpace(string(data))
		c.logf("chap: MS-CHAPv2 authentication failed: %s", msg)
		if c.onFail != nil {
			c.onFail(&AuthError{Message: msg})
		}
	}
}
