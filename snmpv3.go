package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// SNMPv3 with the User-based Security Model (RFC 3414), using only the
// strongest options: HMAC-SHA-512 authentication (usmHMAC384SHA512AuthProtocol,
// RFC 7860) and AES-256 encryption in CFB mode (RFC 3826 construction with a
// 256-bit key). Both are symmetric, so neither is broken by a quantum
// computer: Grover's algorithm at best halves their strength, which leaves
// AES-256 at 128 bits.
//
// With SHA-512 the localized key is 64 bytes, longer than AES-256 needs, so
// the "Blumenthal" and "Reeder" key-extension variants used by different
// SNMP managers produce the same key: the first 32 bytes.

const (
	usmAuthLen = 48 // HMAC-SHA-512 truncated to 384 bits
	snmpMaxMsg = 65507
)

// V3User is a USM user with keys already localized to our engine ID.
type V3User struct {
	Name     string
	EngineID []byte
	AuthKey  []byte // 64 bytes
	PrivKey  []byte // 32 bytes
}

// passwordToKey implements RFC 3414 A.2 with SHA-512: hash a megabyte of
// the repeated password, then localize it to the engine ID.
func passwordToKey(password string, engineID []byte) []byte {
	h := sha512.New()
	pw := []byte(password)
	buf := make([]byte, 64)
	for i := 0; i < 1048576; i += 64 {
		for j := range buf {
			buf[j] = pw[(i+j)%len(pw)]
		}
		h.Write(buf)
	}
	ku := h.Sum(nil)
	h.Reset()
	h.Write(ku)
	h.Write(engineID)
	h.Write(ku)
	return h.Sum(nil)
}

func newV3User(name, authPass, privPass string, engineID []byte) (V3User, error) {
	if len(authPass) < 8 || len(privPass) < 8 {
		return V3User{}, fmt.Errorf("SNMPv3 passwords must be at least 8 characters (use 20 or more)")
	}
	if name == "" || len(name) > 32 {
		return V3User{}, fmt.Errorf("snmp_user must be 1 to 32 characters")
	}
	return V3User{
		Name:     name,
		EngineID: engineID,
		AuthKey:  passwordToKey(authPass, engineID),
		PrivKey:  passwordToKey(privPass, engineID)[:32],
	}, nil
}

// defaultEngineID follows RFC 3411: enterprise 8072 (net-snmp) with the
// high bit set, format 4 (text), then "hekim:" and the host name. It is
// stable across runs, so the receiving manager is configured once.
func defaultEngineID(host string) []byte {
	id := []byte{0x80, 0x00, 0x1f, 0x88, 0x04}
	txt := "hekim:" + host
	if len(txt) > 27 {
		txt = txt[:27]
	}
	return append(id, txt...)
}

func parseEngineID(s string) ([]byte, error) {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "0x")
	b, err := hex.DecodeString(s)
	if err != nil || len(b) < 5 || len(b) > 32 {
		return nil, fmt.Errorf("snmp_engine_id must be 5 to 32 bytes of hex")
	}
	return b, nil
}

// nextBoots keeps snmpEngineBoots growing across runs, as RFC 3414 asks,
// so a receiver can reject replayed traps.
func nextBoots(stateDir string) int64 {
	p := filepath.Join(stateDir, "snmp-boots")
	n := int64(0)
	if b, err := os.ReadFile(p); err == nil {
		n, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	n++
	if n > 2147483646 {
		n = 1
	}
	_ = os.WriteFile(p, []byte(strconv.FormatInt(n, 10)), 0o600)
	return n
}

// buildTrapV3 wraps the same SNMPv2-Trap PDU in an authenticated and
// encrypted SNMPv3 message.
func buildTrapV3(u V3User, boots, etime int64, base string, t Trap, reqID int32, ticks uint32) ([]byte, error) {
	pdu := trapPDU(base, t, reqID, ticks)
	scoped := tlv(berSequence, concat(
		tlv(berOctets, u.EngineID), // contextEngineID
		tlv(berOctets, nil),        // contextName
		pdu,
	))

	salt := make([]byte, 8)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	iv := make([]byte, 16)
	binary.BigEndian.PutUint32(iv[0:], uint32(boots))
	binary.BigEndian.PutUint32(iv[4:], uint32(etime))
	copy(iv[8:], salt)
	blk, err := aes.NewCipher(u.PrivKey)
	if err != nil {
		return nil, err
	}
	enc := make([]byte, len(scoped))
	//lint:ignore SA1019 RFC 3826 specifies CFB-128
	cipher.NewCFBEncrypter(blk, iv).XORKeyStream(enc, scoped)

	placeholder := tlv(berOctets, make([]byte, usmAuthLen))
	usm := tlv(berSequence, concat(
		tlv(berOctets, u.EngineID),
		tlv(berInteger, berInt(boots)),
		tlv(berInteger, berInt(etime)),
		tlv(berOctets, []byte(u.Name)),
		placeholder,
		tlv(berOctets, salt),
	))
	header := tlv(berSequence, concat(
		tlv(berInteger, berInt(int64(reqID))), // msgID
		tlv(berInteger, berInt(snmpMaxMsg)),   // msgMaxSize
		tlv(berOctets, []byte{0x03}),          // msgFlags: auth + priv, not reportable
		tlv(berInteger, berInt(3)),            // msgSecurityModel: USM
	))
	msg := tlv(berSequence, concat(
		tlv(berInteger, berInt(3)), // msgVersion
		header,
		tlv(berOctets, usm),
		tlv(berOctets, enc),
	))

	mac := hmac.New(sha512.New, u.AuthKey)
	mac.Write(msg)
	sum := mac.Sum(nil)[:usmAuthLen]
	i := bytes.Index(msg, placeholder)
	if i < 0 {
		return nil, fmt.Errorf("snmpv3: auth placeholder not found")
	}
	copy(msg[i+2:], sum)
	return msg, nil
}

func concat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
