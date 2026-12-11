package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// A minimal SNMPv2c trap sender (RFC 3416), BER-encoded by hand so the
// binary keeps zero dependencies.

const (
	berInteger   = 0x02
	berOctets    = 0x04
	berOID       = 0x06
	berSequence  = 0x30
	berTimeTicks = 0x43
	berTrapV2    = 0xA7
)

func berLen(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte(n)}, b...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(b))}, b...)
}

func tlv(tag byte, v []byte) []byte {
	out := append([]byte{tag}, berLen(len(v))...)
	return append(out, v...)
}

func berInt(v int64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(v))
	// strip redundant leading bytes, keeping the sign bit right
	for len(b) > 1 && ((b[0] == 0x00 && b[1]&0x80 == 0) || (b[0] == 0xff && b[1]&0x80 != 0)) {
		b = b[1:]
	}
	return b
}

func berUint(tag byte, v uint32) []byte {
	b := berInt(int64(v))
	return tlv(tag, b)
}

func parseOID(s string) ([]uint32, error) {
	parts := strings.Split(strings.Trim(s, "."), ".")
	if len(parts) < 2 {
		return nil, fmt.Errorf("OID %q too short", s)
	}
	o := make([]uint32, len(parts))
	for i, p := range parts {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("OID %q: %v", s, err)
		}
		o[i] = uint32(v)
	}
	if o[0] > 2 || (o[0] < 2 && o[1] > 39) {
		return nil, fmt.Errorf("OID %q: invalid first arcs", s)
	}
	return o, nil
}

func encodeOID(o []uint32) []byte {
	b := []byte{byte(o[0]*40 + o[1])}
	for _, v := range o[2:] {
		var tmp []byte
		tmp = append(tmp, byte(v&0x7f))
		v >>= 7
		for v > 0 {
			tmp = append([]byte{byte(v&0x7f) | 0x80}, tmp...)
			v >>= 7
		}
		b = append(b, tmp...)
	}
	return tlv(berOID, b)
}

func mustOID(s string) []byte {
	o, err := parseOID(s)
	if err != nil {
		panic(err)
	}
	return encodeOID(o)
}

func varbind(oid string, val []byte) []byte {
	return tlv(berSequence, append(mustOID(oid), val...))
}

// Trap is what Hekim tells the management system.
type Trap struct {
	Pending     bool // true: patches waiting; false: cleared
	Host        string
	Outstanding int
	Reboot      bool
	Summary     string
}

func uptimeTicks() uint32 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) == 0 {
		return 0
	}
	s, _ := strconv.ParseFloat(f[0], 64)
	return uint32(uint64(s*100) & 0xffffffff)
}

// trapPDU lays out the OIDs under base (see HEKIM-MIB.txt):
//
//	base.0.1  hekimPatchPending   (notification)
//	base.0.2  hekimPatchCleared   (notification)
//	base.1.1  hekimHost           OCTET STRING
//	base.1.2  hekimOutstanding    INTEGER
//	base.1.3  hekimRebootRequired INTEGER 1=yes 2=no
//	base.1.4  hekimSummary        OCTET STRING
func trapPDU(base string, t Trap, reqID int32, ticks uint32) []byte {
	notif := base + ".0.2"
	if t.Pending {
		notif = base + ".0.1"
	}
	reboot := int64(2)
	if t.Reboot {
		reboot = 1
	}
	sum := t.Summary
	if len(sum) > 255 {
		sum = sum[:255]
	}
	var vbs []byte
	vbs = append(vbs, varbind("1.3.6.1.2.1.1.3.0", berUint(berTimeTicks, ticks))...)
	vbs = append(vbs, varbind("1.3.6.1.6.3.1.1.4.1.0", mustOID(notif))...)
	vbs = append(vbs, varbind(base+".1.1", tlv(berOctets, []byte(t.Host)))...)
	vbs = append(vbs, varbind(base+".1.2", tlv(berInteger, berInt(int64(t.Outstanding))))...)
	vbs = append(vbs, varbind(base+".1.3", tlv(berInteger, berInt(reboot)))...)
	vbs = append(vbs, varbind(base+".1.4", tlv(berOctets, []byte(sum)))...)

	pdu := tlv(berInteger, berInt(int64(reqID)))
	pdu = append(pdu, tlv(berInteger, []byte{0})...) // error-status
	pdu = append(pdu, tlv(berInteger, []byte{0})...) // error-index
	pdu = append(pdu, tlv(berSequence, vbs)...)
	return tlv(berTrapV2, pdu)
}

// buildTrap builds an SNMPv2c message: no encryption, community string in
// clear text. Only used when require_pq = no.
func buildTrap(community, base string, t Trap, reqID int32, ticks uint32) []byte {
	msg := tlv(berInteger, []byte{1}) // version: 1 = SNMPv2c
	msg = append(msg, tlv(berOctets, []byte(community))...)
	msg = append(msg, trapPDU(base, t, reqID, ticks)...)
	return tlv(berSequence, msg)
}

func newReqID() int32 {
	var rb [4]byte
	_, _ = rand.Read(rb[:])
	return int32(binary.BigEndian.Uint32(rb[:]) & 0x7fffffff)
}

func sendTraps(targets []string, pkt []byte) error {
	var errs []string
	for _, tg := range targets {
		if !strings.Contains(tg, ":") || strings.HasSuffix(tg, "]") {
			tg = net.JoinHostPort(strings.Trim(tg, "[]"), "162")
		}
		conn, err := net.DialTimeout("udp", tg, 5*time.Second)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		_, err = conn.Write(pkt)
		conn.Close()
		if err != nil {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("snmp: %s", strings.Join(errs, "; "))
	}
	return nil
}
