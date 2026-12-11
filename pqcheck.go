package main

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// `hekim pq` checks whether the services listening on this server offer
// post-quantum key exchange: TLS services (HTTPS, IMAPS, SMTP with
// STARTTLS ...) for hybrid ML-KEM, and SSH for mlkem768x25519 or
// sntrup761x25519. It only reads what each server offers; it changes
// nothing and needs no root.

type PQResult struct {
	Port     int    `json:"port"`
	Addr     string `json:"address"`
	Protocol string `json:"protocol"` // tls | starttls-smtp | ssh | unknown
	PQ       bool   `json:"post_quantum"`
	Detail   string `json:"detail"`
}

var pqSSHKex = []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"}

type listener struct {
	addr string
	port int
}

// listeners reads every TCP listening socket from /proc/net.
func listeners() []listener {
	seen := map[string]bool{}
	var out []listener
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n")[1:] {
			fs := strings.Fields(l)
			if len(fs) < 4 || fs[3] != "0A" {
				continue
			}
			a, p, ok := strings.Cut(fs[1], ":")
			if !ok {
				continue
			}
			pn, _ := strconv.ParseUint(p, 16, 16)
			raw, err := hex.DecodeString(a)
			if err != nil {
				continue
			}
			for i := 0; i+4 <= len(raw); i += 4 {
				raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
			}
			ip := net.IP(raw)
			host := ip.String()
			if ip.IsUnspecified() {
				host = "127.0.0.1"
				if len(raw) == 16 && ip.To4() == nil {
					host = "::1"
				}
			}
			k := fmt.Sprint(pn)
			if seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, listener{addr: host, port: int(pn)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].port < out[j].port })
	return out
}

func pqCheckAll(timeout time.Duration) []PQResult {
	var out []PQResult
	for _, l := range listeners() {
		out = append(out, pqCheck(l.addr, l.port, timeout))
	}
	return out
}

func pqCheck(host string, port int, timeout time.Duration) PQResult {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	res := PQResult{Port: port, Addr: addr, Protocol: "unknown"}
	// Peek at what the server says first, without sending anything.
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	br := bufio.NewReader(conn)
	first, _ := br.ReadString('\n')
	conn.Close()
	switch {
	case strings.HasPrefix(first, "SSH-"):
		return sshCheck(addr, timeout)
	case strings.HasPrefix(first, "220") && (port == 25 || port == 587 || port == 2525 || strings.Contains(strings.ToUpper(first), "SMTP") || strings.Contains(strings.ToUpper(first), "ESMTP")):
		return tlsCheck(addr, timeout, "starttls-smtp")
	case first != "":
		res.Detail = "speaks a plaintext protocol: " + strings.TrimSpace(truncate(first, 60))
		return res
	}
	return tlsCheck(addr, timeout, "tls")
}

func tlsDial(addr string, timeout time.Duration, proto string, curves []tls.CurveID) error {
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if proto == "starttls-smtp" {
		br := bufio.NewReader(conn)
		if err := smtpExpect(br, "220"); err != nil {
			return err
		}
		fmt.Fprintf(conn, "EHLO hekim.local\r\n")
		if err := smtpExpect(br, "250"); err != nil {
			return err
		}
		fmt.Fprintf(conn, "STARTTLS\r\n")
		if err := smtpExpect(br, "220"); err != nil {
			return errors.New("no STARTTLS")
		}
	}
	// Certificates are not checked: this only asks which key exchange the
	// server agrees to, and the server is local.
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, CurvePreferences: curves}
	if len(curves) == 1 && curves[0] == tls.X25519MLKEM768 {
		cfg.MinVersion = tls.VersionTLS13
	}
	return tls.Client(conn, cfg).Handshake()
}

func smtpExpect(br *bufio.Reader, code string) error {
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if !strings.HasPrefix(l, code) {
			return fmt.Errorf("unexpected reply %q", strings.TrimSpace(l))
		}
		if len(l) < 4 || l[3] != '-' {
			return nil
		}
	}
}

func tlsCheck(addr string, timeout time.Duration, proto string) PQResult {
	res := PQResult{Addr: addr, Protocol: proto}
	_, p, _ := net.SplitHostPort(addr)
	res.Port, _ = strconv.Atoi(p)
	if err := tlsDial(addr, timeout, proto, []tls.CurveID{tls.X25519MLKEM768}); err == nil {
		res.PQ = true
		res.Detail = "TLS 1.3 with X25519MLKEM768"
		return res
	}
	if err := tlsDial(addr, timeout, proto, nil); err == nil {
		res.Detail = "TLS works, but only with classical key exchange; enable X25519MLKEM768 (OpenSSL 3.5+, Go 1.24+, BoringSSL, recent nginx/HAProxy builds)"
		return res
	}
	res.Protocol = "unknown"
	res.Detail = "not TLS, or TLS failed"
	if isHTTP(addr, timeout) {
		res.Protocol = "http"
		res.Detail = "plain HTTP: not encrypted at all"
	}
	return res
}

// sshCheck reads the server's KEXINIT and looks for a post-quantum key
// exchange. Nothing is authenticated; the connection closes right after.
func sshCheck(addr string, timeout time.Duration) PQResult {
	res := PQResult{Addr: addr, Protocol: "ssh"}
	_, p, _ := net.SplitHostPort(addr)
	res.Port, _ = strconv.Atoi(p)
	kex, banner, err := sshKex(addr, timeout)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	for _, k := range kex {
		if contains(pqSSHKex, k) {
			res.PQ = true
			res.Detail = fmt.Sprintf("%s offers %s", banner, k)
			return res
		}
	}
	res.Detail = banner + " offers no post-quantum key exchange; OpenSSH 9.0+ has sntrup761x25519, 9.9+ has mlkem768x25519"
	return res
}

func sshKex(addr string, timeout time.Duration) ([]string, string, error) {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "SSH-2.0-hekim_%s\r\n", version)
	return parseSSHHello(bufio.NewReader(conn))
}

func parseSSHHello(br *bufio.Reader) ([]string, string, error) {
	banner := ""
	for i := 0; i < 20; i++ {
		l, err := br.ReadString('\n')
		if err != nil {
			return nil, "", err
		}
		if strings.HasPrefix(l, "SSH-") {
			banner = strings.TrimSpace(l)
			break
		}
	}
	if banner == "" {
		return nil, "", errors.New("no SSH banner")
	}
	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, banner, err
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	if plen < 22 || plen > 65536 {
		return nil, banner, errors.New("bad SSH packet")
	}
	body := make([]byte, plen-1)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, banner, err
	}
	if body[0] != 20 { // SSH_MSG_KEXINIT
		return nil, banner, errors.New("first SSH packet is not KEXINIT")
	}
	rest := body[17:] // message type + 16-byte cookie
	if len(rest) < 4 {
		return nil, banner, errors.New("short KEXINIT")
	}
	n := binary.BigEndian.Uint32(rest[:4])
	if int(n) > len(rest)-4 {
		return nil, banner, errors.New("short KEXINIT")
	}
	return strings.Split(string(rest[4:4+n]), ","), banner, nil
}

func pqCmd(asJSON bool) int {
	rs := pqCheckAll(3 * time.Second)
	if asJSON {
		b, _ := json.MarshalIndent(rs, "", "  ")
		fmt.Println(string(b))
	} else {
		fmt.Printf("Post-quantum check of services listening on this host\n\n")
		ready, classical := 0, 0
		for _, r := range rs {
			mark := "  -  "
			switch {
			case r.PQ:
				mark = " PQ  "
				ready++
			case r.Protocol != "unknown":
				mark = " !!  "
				classical++
			}
			fmt.Printf("%s %-22s %-14s %s\n", mark, r.Addr, r.Protocol, r.Detail)
		}
		fmt.Printf("\n%d post-quantum, %d classical only, %d other\n", ready, classical, len(rs)-ready-classical)
		fmt.Println("Want the same check for a public domain? https://pq.akcin.net")
	}
	for _, r := range rs {
		if !r.PQ && r.Protocol != "unknown" {
			return 2
		}
	}
	return 0
}

func isHTTP(addr string, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	fmt.Fprintf(conn, "HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
	l, _ := bufio.NewReader(conn).ReadString('\n')
	return strings.HasPrefix(l, "HTTP/")
}
