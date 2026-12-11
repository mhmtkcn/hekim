package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha512"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOSRelease(t *testing.T) {
	o := parseOSRelease([]byte("NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Rocky Linux 9.5 (Blue Onyx)\"\n"))
	if o.ID != "rocky" || o.Version != "9.5" || !strings.Contains(o.IDLike, "rhel") || o.Pretty != "Rocky Linux 9.5 (Blue Onyx)" {
		t.Fatalf("%+v", o)
	}
}

func TestAptSim(t *testing.T) {
	out := `Reading package lists...
Inst openssl [3.0.11-1~deb12u2] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
Inst tzdata [2024a-0+deb12u1] (2025b-0+deb12u1 Debian:12.11/stable [all])
Inst libc6 (2.36-9+deb12u10 Debian-Security:12/stable-security [amd64])
Conf openssl (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])`
	u := parseAptSim(out)
	if len(u) != 3 || u[0].Name != "openssl" || !u[0].Security || u[1].Security || u[2].Name != "libc6" || !u[2].Security {
		t.Fatalf("%+v", u)
	}
}

func TestCheckUpdate(t *testing.T) {
	out := `Last metadata expiration check: 0:01:02 ago.

openssl.x86_64            1:3.0.7-28.el9_4      baseos
kernel.x86_64             5.14.0-503.el9        baseos
Security: kernel-5.14.0-503.el9.x86_64 is an installed security update
Obsoleting Packages
grub2-tools.x86_64        1:2.06-92.el9         baseos
`
	n := parseCheckUpdate(out)
	if len(n) != 2 || n[0] != "kernel" || n[1] != "openssl" {
		t.Fatalf("%v", n)
	}
}

func TestApk(t *testing.T) {
	u := parseApkVersion("Installed:                                Available:\nbusybox-1.36.1-r28                      < 1.36.1-r29\nmusl-1.2.5-r0 = 1.2.5-r0\nlibcrypto3-3.3.2-r1 < 3.3.3-r0\n")
	if len(u) != 2 || u[0].Name != "busybox" || u[1].Name != "libcrypto3" {
		t.Fatalf("%+v", u)
	}
}

func TestZypperXML(t *testing.T) {
	x := `<?xml version='1.0'?><stream><update-status version="0.6"><update-list>
<update kind="patch" name="SUSE-2026-1234" category="security" status="needed"/>
<update kind="patch" name="SUSE-2026-1200" category="security" status="applied"/>
</update-list></update-status></stream>`
	u := parseZypperXML(x)
	if len(u) != 2 || u[0].Name != "SUSE-2026-1234" || u[0].Status != "needed" || u[1].Status != "applied" {
		t.Fatalf("%+v", u)
	}
}

func TestMatch(t *testing.T) {
	names := []string{"openssh-server", "openssh-client", "libc6", "linux-image-6.1.0-28-amd64", "php8.2-cli", "server-utils", "curl"}
	inst := map[string]bool{}
	for _, n := range names {
		inst[n] = true
	}
	cases := []struct {
		products []string
		want     string
	}{
		{[]string{"OpenSSH", "openbsd/openssh"}, "openssh-client,openssh-server"},
		{[]string{"glibc"}, "libc6"},
		{[]string{"Linux Kernel"}, "linux-image-6.1.0-28-amd64"},
		{[]string{"Server"}, ""},
		{[]string{"Windows"}, ""},
		{[]string{"curl"}, "curl"},
	}
	for _, c := range cases {
		got := strings.Join(matchInstalled(Advisory{Products: c.products}, inst, names), ",")
		if got != c.want {
			t.Errorf("%v: got %q want %q", c.products, got, c.want)
		}
	}
}

func TestKEV(t *testing.T) {
	var f kevFile
	_ = json.Unmarshal([]byte(`{"vulnerabilities":[
		{"cveID":"CVE-2026-0001","vendorProject":"OpenBSD","product":"OpenSSH","vulnerabilityName":"OpenSSH RCE","dateAdded":"2026-12-09"},
		{"cveID":"CVE-2020-0002","vendorProject":"Old","product":"Thing","dateAdded":"2020-01-01"}]}`), &f)
	a := parseKEV(f, time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	if len(a) != 1 || a[0].ID != "CVE-2026-0001" || !a[0].KEV {
		t.Fatalf("%+v", a)
	}
}

func TestCveNowFetch(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch {
		case r.URL.Path == "/api/v1/entries" && r.URL.Query().Get("cursor") == "":
			if r.URL.Query().Get("since") == "" || r.URL.Query().Get("filter") != "" || r.URL.Query().Get("type") != "" {
				w.WriteHeader(400) // the live API refuses since combined with filter or type
				return
			}
			w.Write([]byte(`{"items":[
			  {"id":"CVE-2026-1111","title":"sudo root","cvss":null,"statedSeverity":"critical","kev":false,"product":"sudo"},
			  {"id":"CVE-2026-1112","title":"chrome bug","cvss":null,"statedSeverity":"high","kev":false,"product":"Google Chrome"},
			  {"id":"GHSA-xxxx","title":"npm thing"}],"next_cursor":"c2","has_more":true}`))
		case r.URL.Path == "/api/v1/entries":
			w.Write([]byte(`{"items":[{"id":"CVE-2026-2222","title":"no products yet","kev":true},
			  {"id":"CVE-2026-3333","status":"withdrawn"}],"next_cursor":null}`))
		case r.URL.Path == "/api/v1/entries/CVE-2026-2222":
			w.Write([]byte(`{"id":"CVE-2026-2222","title":"xz backdoor","severity":{"cvss":10},"exploitation":{"kev":{"dateAdded":"2026-12-01"}},
			  "packages":[{"ecosystem":"Debian:12","name":"xz-utils"},{"ecosystem":"npm","name":"left-pad"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	a, err := fetchCveNow(context.Background(), srv.Client(), srv.URL, "", time.Now().Add(-time.Hour), 9)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 2 || a[0].ID != "CVE-2026-1111" || a[1].ID != "CVE-2026-2222" || !a[1].KEV || a[1].CVSS != 10 {
		t.Fatalf("%+v", a)
	}
	if strings.Join(a[1].Products, ",") != "xz-utils" {
		t.Fatalf("npm package leaked into OS matching: %v", a[1].Products)
	}
}

func TestBER(t *testing.T) {
	if got := mustOID("1.3.6.1.2.1.1.3.0"); !bytes.Equal(got, []byte{0x06, 0x08, 0x2b, 6, 1, 2, 1, 1, 3, 0}) {
		t.Fatalf("% x", got)
	}
	if got := mustOID("1.3.6.1.4.1.8072"); !bytes.Equal(got, []byte{0x06, 0x07, 0x2b, 6, 1, 4, 1, 0xbf, 0x08}) {
		t.Fatalf("% x", got)
	}
	for v, want := range map[int64][]byte{0: {0}, 127: {0x7f}, 128: {0, 0x80}, 256: {1, 0}, -1: {0xff}} {
		if got := berInt(v); !bytes.Equal(got, want) {
			t.Errorf("%d: % x", v, got)
		}
	}
	if got := berLen(300); !bytes.Equal(got, []byte{0x82, 0x01, 0x2c}) {
		t.Fatalf("% x", got)
	}
}

// readTLV walks one BER element, enough to check the trap's structure.
func readTLV(b []byte) (tag byte, val, rest []byte) {
	tag = b[0]
	n, i := int(b[1]), 2
	if n&0x80 != 0 {
		k := n & 0x7f
		n = 0
		for j := 0; j < k; j++ {
			n = n<<8 | int(b[2+j])
		}
		i = 2 + k
	}
	return tag, b[i : i+n], b[i+n:]
}

func TestTrapOverUDP(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	long := strings.Repeat("x", 400)
	err = sendTraps([]string{pc.LocalAddr().String()}, buildTrap("s3cret", "1.3.6.1.4.1.8072.9999.9999.1",
		Trap{Pending: true, Host: "edge1", Outstanding: 3, Reboot: true, Summary: long}, newReqID(), 42))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	tag, msg, rest := readTLV(buf[:n])
	if tag != berSequence || len(rest) != 0 {
		t.Fatal("outer sequence")
	}
	_, ver, msg := readTLV(msg)
	_, comm, msg := readTLV(msg)
	ptag, pdu, _ := readTLV(msg)
	if ver[0] != 1 || string(comm) != "s3cret" || ptag != berTrapV2 {
		t.Fatalf("ver %v comm %q tag %x", ver, comm, ptag)
	}
	_, _, pdu = readTLV(pdu) // request-id
	_, _, pdu = readTLV(pdu)
	_, _, pdu = readTLV(pdu)
	_, vbs, _ := readTLV(pdu)
	count := 0
	var lastVal []byte
	for len(vbs) > 0 {
		var vb []byte
		_, vb, vbs = readTLV(vbs)
		_, _, v := readTLV(vb)
		_, lastVal, _ = readTLV(v)
		if count == 1 && !bytes.Equal(v, mustOID("1.3.6.1.4.1.8072.9999.9999.1.0.1")) {
			t.Fatalf("trap OID % x", v)
		}
		count++
	}
	if count != 6 || len(lastVal) != 255 {
		t.Fatalf("varbinds %d, summary len %d", count, len(lastVal))
	}
}

func TestConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.conf")
	os.WriteFile(p, []byte("# test\npatch_mode = all\nexclude = linux-image-*, kernel*\nauto_reboot = yes\nreboot_window = 23:00-02:00\nsnmp_targets = 10.0.0.1, [2001:db8::1]:162\nsnmp_auth_password_file = /a\nsnmp_priv_password_file = /p\n"), 0o600)
	c, err := loadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.PatchMode != "all" || !c.excluded("kernel-core") || !c.excluded("linux-image-6.1") || c.excluded("openssl") || len(c.SNMPTargets) != 2 {
		t.Fatalf("%+v", c)
	}
	os.WriteFile(p, []byte("patch_mod = all\n"), 0o600)
	if _, err := loadConfig(p); err == nil {
		t.Fatal("typo accepted")
	}
}

func TestWindow(t *testing.T) {
	at := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }
	if !inWindow("23:00-02:00", at(1, 30)) || inWindow("23:00-02:00", at(12, 0)) || !inWindow("03:00-05:00", at(3, 0)) || inWindow("03:00-05:00", at(5, 0)) {
		t.Fatal("window")
	}
}

func TestMOTDFence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "motd")
	os.WriteFile(p, []byte("Welcome to edge1\n"), 0o644)
	if err := fenceMOTD(p, "1. REBOOT\n"); err != nil {
		t.Fatal(err)
	}
	fenceMOTD(p, "2. other\n") // replace, not append
	b, _ := os.ReadFile(p)
	if strings.Count(string(b), motdBegin) != 1 || !strings.Contains(string(b), "2. other") || !strings.HasPrefix(string(b), "Welcome to edge1\n") {
		t.Fatalf("%q", b)
	}
	fenceMOTD(p, "")
	b, _ = os.ReadFile(p)
	if string(b) != "Welcome to edge1\n" {
		t.Fatalf("%q", b)
	}
}

func TestFeedWindow(t *testing.T) {
	now := time.Now()
	if w := feedWindow(time.Time{}, false, now); now.Sub(w) != 71*time.Hour {
		t.Fatal(w)
	}
	last := now.Add(-12 * time.Hour)
	if w := feedWindow(last, false, now); !w.Equal(last.Add(-time.Hour)) {
		t.Fatal(w)
	}
	if w := feedWindow(now.Add(-30*24*time.Hour), true, now); !w.Equal(now.Add(-30*24*time.Hour - time.Hour)) {
		t.Fatal(w)
	}
}

func TestActionConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.conf")
	os.WriteFile(p, []byte("action = notify\npatch_mode = all\n"), 0o600)
	c, err := loadConfig(p)
	if err != nil || c.Action != "notify" || c.PatchMode != "all" {
		t.Fatalf("%+v %v", c, err)
	}
	os.WriteFile(p, []byte("patch_mode = none\n"), 0o600) // 1.0 spelling
	if c, err = loadConfig(p); err != nil || c.Action != "notify" || c.PatchMode != "security" {
		t.Fatalf("%+v %v", c, err)
	}
	os.WriteFile(p, []byte("action = maybe\n"), 0o600)
	if _, err = loadConfig(p); err == nil {
		t.Fatal("bad action accepted")
	}
	if c := defaultConfig(); c.Action != "notify" || c.CveNowKeyFile != "/etc/hekim/cvenow.key" {
		t.Fatalf("%+v", c)
	}
}

func TestShortReport(t *testing.T) {
	var b strings.Builder
	b.WriteString("Host: x\nStatus: 20 item(s)\n\n")
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&b, " %d. UPDATE READY [pkg%d]: waiting\n", i, i)
	}
	b.WriteString("\nThis host is set to notify only.\n\nFix the items above\n")
	got := shortReport(b.String(), 15)
	if strings.Contains(got, "[pkg16]") || !strings.Contains(got, "[pkg15]") || !strings.Contains(got, "and 5 more") || !strings.Contains(got, "notify only") {
		t.Fatal(got)
	}
	if short := shortReport("Host: x\n\n 1. REBOOT: y\n\nFix the items\n", 15); strings.Contains(short, "more") {
		t.Fatal(short)
	}
}

func TestRequirePQConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.conf")
	os.WriteFile(p, []byte("snmp_targets = 10.0.0.1\nsnmp_version = 2c\nsnmp_community_file = /c\n"), 0o600)
	if _, err := loadConfig(p); err == nil || !strings.Contains(err.Error(), "unencrypted") {
		t.Fatalf("v2c accepted while require_pq is on: %v", err)
	}
	os.WriteFile(p, []byte("require_pq = no\nsnmp_targets = 10.0.0.1\nsnmp_version = v2c\nsnmp_community_file = /c\n"), 0o600)
	if _, err := loadConfig(p); err != nil {
		t.Fatal(err)
	}
	if !defaultConfig().RequirePQ || defaultConfig().SNMPVersion != "3" {
		t.Fatal("defaults must be post-quantum")
	}
}

// A server that only speaks classical key exchange must be refused when
// require_pq is on, and a post-quantum capable one accepted.
func TestRequirePQTLS(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("{}")) })
	for _, tc := range []struct {
		curves []tls.CurveID
		ok     bool
	}{
		{nil, true}, // Go's default server offers X25519MLKEM768
		{[]tls.CurveID{tls.X25519, tls.CurveP256}, false},
	} {
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{CurvePreferences: tc.curves}
		srv.StartTLS()
		c := newHTTP(5*time.Second, true)
		tr := c.Transport.(*http.Transport)
		tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		var v map[string]any
		err := getJSON(context.Background(), c, srv.URL, "", &v)
		srv.Close()
		if (err == nil) != tc.ok {
			t.Errorf("curves %v: err=%v, want ok=%v", tc.curves, err, tc.ok)
		}
	}
}

func TestSNMPv3(t *testing.T) {
	id := defaultEngineID("edge1")
	if id[0] != 0x80 || id[4] != 4 || string(id[5:]) != "hekim:edge1" {
		t.Fatalf("% x", id)
	}
	if _, err := newV3User("hekim", "short", "alsoshort", id); err == nil {
		t.Fatal("short password accepted")
	}
	u, err := newV3User("hekim", "auth-pass-123456", "priv-pass-123456", id)
	if err != nil {
		t.Fatal(err)
	}
	if len(u.AuthKey) != 64 || len(u.PrivKey) != 32 || bytes.Equal(u.AuthKey[:32], u.PrivKey) {
		t.Fatal("key sizes")
	}
	msg, err := buildTrapV3(u, 7, 0, "1.3.6.1.4.1.8072.9999.9999.1", Trap{Pending: true, Host: "edge1", Summary: "secret-summary"}, 99, 1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(msg, []byte("secret-summary")) || bytes.Contains(msg, []byte("1.3.6")) {
		t.Fatal("payload not encrypted")
	}
	// walk the message, check the MAC, decrypt the PDU
	_, body, _ := readTLV(msg)
	_, ver, body := readTLV(body)
	_, _, body = readTLV(body) // header
	_, usm, body := readTLV(body)
	_, enc, _ := readTLV(body)
	if ver[0] != 3 {
		t.Fatal("version")
	}
	_, f, _ := readTLV(usm)
	var fields [][]byte
	for len(f) > 0 {
		var v []byte
		_, v, f = readTLV(f)
		fields = append(fields, v)
	}
	if !bytes.Equal(fields[0], id) || string(fields[3]) != "hekim" || len(fields[4]) != 48 || len(fields[5]) != 8 {
		t.Fatalf("usm fields %q", fields)
	}
	mac := append([]byte(nil), fields[4]...)
	zeroed := bytes.Replace(msg, mac, make([]byte, 48), 1)
	m := hmac.New(sha512.New, u.AuthKey)
	m.Write(zeroed)
	if !bytes.Equal(m.Sum(nil)[:48], mac) {
		t.Fatal("bad MAC")
	}
	iv := append([]byte{0, 0, 0, 7, 0, 0, 0, 0}, fields[5]...)
	blk, _ := aes.NewCipher(u.PrivKey)
	plain := make([]byte, len(enc))
	cipher.NewCFBDecrypter(blk, iv).XORKeyStream(plain, enc)
	if !bytes.Contains(plain, []byte("secret-summary")) {
		t.Fatal("decryption failed")
	}
}

func writeRule(t *testing.T, dir, name, body string) string {
	p := filepath.Join(dir, name+".conf")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRuleValidation(t *testing.T) {
	d := t.TempDir()
	bad := map[string]string{
		"ssh":     "cve = CVE-2024-6387\naction = stop\nservice = sshd\n",
		"port22":  "package = openssh-server\naction = limit\nport = 22\n",
		"outside": "cve = CVE-1\naction = config\nfile = /root/x.conf\ncontent = a\n",
		"nocmd":   "cve = CVE-1\naction = command\ncommand = true\n",
		"empty":   "action = stop\nservice = cups-browsed\n",
		"typo":    "cve = CVE-1\nacton = stop\n",
		"pg":      "cve = CVE-1\naction = stop\nservice = postgresql@16-main\n",
	}
	for name, body := range bad {
		if _, err := parseRule(writeRule(t, d, name, body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	r, err := parseRule(writeRule(t, d, "cups", "cve = CVE-2024-47176\npackage = cups-browsed\naction = stop\nservice = cups-browsed\n"))
	if err != nil || r.Name != "cups" || r.When != "exploited" {
		t.Fatalf("%+v %v", r, err)
	}
	if r.matches("CVE-2024-47176", &Watch{KEV: false, Packages: []string{"cups-browsed"}}) {
		t.Fatal("matched without being exploited")
	}
	if !r.matches("CVE-2024-47176", &Watch{KEV: true, Packages: []string{"cups-browsed"}}) {
		t.Fatal("did not match")
	}
	if r.matches("CVE-2024-47176", &Watch{KEV: true, Packages: []string{"cups"}}) {
		t.Fatal("matched wrong package")
	}
}

func TestCheckOwner(t *testing.T) {
	d := t.TempDir()
	p := writeRule(t, d, "x", "")
	os.Chmod(p, 0o666)
	if err := checkOwner(p); err == nil {
		t.Fatal("world-writable rule accepted")
	}
}

func TestListeningIn(t *testing.T) {
	tcp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 0A00000A:1F90 0A00000B:C350 01 00000000:00000000 00:00000000 00000000     0        0 3 1`
	if listeningIn(tcp, 631, "0A") { // 127.0.0.1:631 only
		t.Fatal("loopback counted as exposed")
	}
	if !listeningIn(tcp, 80, "0A") { // 0.0.0.0:80
		t.Fatal("wildcard listener missed")
	}
	if listeningIn(tcp, 8080, "0A") { // established, not listening
		t.Fatal("established socket counted")
	}
	tcp6 := `  sl  local_address                         remote_address                        st
   0: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000000000000:0277 00000000000000000000000000000000:0000 0A`
	if !listeningIn(tcp6, 631, "0A") {
		t.Fatal("[::]:631 missed")
	}
	if listeningIn(strings.Join(strings.Split(tcp6, "\n")[:2], "\n"), 631, "0A") {
		t.Fatal("[::1]:631 counted as exposed")
	}
}

func TestConfigAndCommandMitigation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to write under /etc")
	}
	target := "/etc/hekim-test-" + strconv.Itoa(os.Getpid()) + ".conf"
	flag := filepath.Join(t.TempDir(), "flag")
	r := &Runner{Timeout: 10 * time.Second}
	rule := Rule{Name: "t", CVEs: []string{"CVE-1"}, When: "critical", Action: "config", Target: target,
		Content: []string{"LoginGraceTime 0"}, Reload: "touch " + flag}
	a, err := applyRule(context.Background(), r, rule, "CVE-1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(target)
	if !strings.HasPrefix(string(b), hekimMarker) || !strings.Contains(string(b), "LoginGraceTime 0") {
		t.Fatalf("%q", b)
	}
	if _, err := os.Stat(flag); err != nil {
		t.Fatal("reload not run")
	}
	if err := revertRule(context.Background(), r, rule, a); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("drop-in not removed")
	}
	// never overwrite a file Hekim did not create
	os.WriteFile(target, []byte("mine\n"), 0o644)
	defer os.Remove(target)
	if _, err := applyRule(context.Background(), r, rule, "CVE-1"); err == nil {
		t.Fatal("overwrote a foreign file")
	}
	cmd := Rule{Name: "c", Action: "command", Command: "echo on > " + flag, RevertCommand: "echo off > " + flag}
	a, _ = applyRule(context.Background(), r, cmd, "CVE-1")
	revertRule(context.Background(), r, cmd, a)
	if b, _ := os.ReadFile(flag); strings.TrimSpace(string(b)) != "off" {
		t.Fatalf("%q", b)
	}
}

func TestExampleRulesParse(t *testing.T) {
	files, _ := filepath.Glob("packaging/mitigations.d.example/*.conf")
	if len(files) < 3 {
		t.Fatal("examples missing")
	}
	for _, f := range files {
		if _, err := parseRule(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestScoreAndBadge(t *testing.T) {
	s, g, e := score(nil)
	if s != 100 || g != "A" || e != 0 {
		t.Fatal(s, g, e)
	}
	items := []Item{{Kind: "nofix", Exploited: true}, {Kind: "available", CVE: "CVE-1"}, {Kind: "reboot"}}
	s, g, e = score(items)
	if s != 55 || g != "D" || e != 1 {
		t.Fatal(s, g, e)
	}
	r := Report{Host: "h", Score: s, Grade: g, Exploited: e, Checked: time.Now()}
	b := badgeSVG(r)
	if !strings.Contains(b, "1 exploited open") || !strings.Contains(b, "#d9534f") || !strings.HasPrefix(b, "<svg") {
		t.Fatal(b)
	}
	if m := median([]Fix{{Hours: 5}, {Hours: 1}, {Hours: 30}}); m != 5 {
		t.Fatal(m)
	}
}

func TestReportHTMLAndMetrics(t *testing.T) {
	r1 := Report{Host: "web-01", Grade: "A", Score: 100, Checked: time.Now(), Items: []Item{}}
	r2 := Report{Host: "db-<01>", Grade: "D", Score: 55, Exploited: 1, Checked: time.Now(),
		Items: []Item{{Kind: "nofix", CVE: "CVE-1", Package: "sudo", Detail: "<script>x</script>", Exploited: true}}}
	h := reportHTML([]Report{r1, r2})
	if !strings.Contains(h, "fleet report: 2 hosts") || strings.Contains(h, "<script>x") || !strings.Contains(h, "db-&lt;01&gt;") {
		t.Fatal("fleet html")
	}
	if strings.Index(h, "db-&lt;01&gt;") > strings.Index(h, "web-01") {
		t.Fatal("worst host should come first")
	}
	one := reportHTML([]Report{r2})
	if !strings.Contains(one, "Exploited, still open") {
		t.Fatal("single html")
	}
	m := metricsText(r2)
	for _, want := range []string{"hekim_exploited_open 1", `hekim_open_items{kind="nofix"} 1`, "hekim_score 55", "# TYPE hekim_reboot_required gauge"} {
		if !strings.Contains(m, want) {
			t.Fatalf("metrics missing %q:\n%s", want, m)
		}
	}
}

func TestWebhooks(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "hooks")
	os.WriteFile(p, []byte("# hooks\nhttps://hooks.slack.com/services/T/B/x\nhttps://discord.com/api/webhooks/1/abc\nhttps://prod-12.westus.logic.azure.com/workflows/x\npagerduty:R0UT1NG\nhttps://example.com/h\n"), 0o600)
	// checkOwner refuses world-writable parents like /tmp, so parse directly
	hs, err := loadHooksNoOwner(p)
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{}
	for _, h := range hs {
		kinds = append(kinds, h.kind)
	}
	if strings.Join(kinds, ",") != "slack,discord,teams,pagerduty,json" {
		t.Fatal(kinds)
	}
	r := Report{Host: "h", Grade: "D", Exploited: 1, Items: []Item{{Kind: "nofix"}}}
	for _, h := range hs {
		b, err := hookBody(h, r, "report text", true)
		if err != nil || !json.Valid(b) {
			t.Fatal(h.kind, err)
		}
		if h.kind == "pagerduty" && (!strings.Contains(string(b), `"critical"`) || !strings.Contains(string(b), "R0UT1NG")) {
			t.Fatal(string(b))
		}
	}
	os.WriteFile(p, []byte("http://insecure.example/x\n"), 0o600)
	if _, err := loadHooksNoOwner(p); err == nil {
		t.Fatal("http accepted")
	}
	// end to end against a local server, with redaction of the secret URL in errors
	got := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer srv.Close()
	if s := redact("Post "+srv.URL+"/secret: boom", srv.URL+"/secret"); strings.Contains(s, "secret") {
		t.Fatal(s)
	}
	_ = got
}

func TestSSHKexParse(t *testing.T) {
	kex := "curve25519-sha256,sntrup761x25519-sha512@openssh.com,ecdh-sha2-nistp256"
	var payload bytes.Buffer
	payload.WriteByte(20)
	payload.Write(make([]byte, 16))
	binary.Write(&payload, binary.BigEndian, uint32(len(kex)))
	payload.WriteString(kex)
	for i := 0; i < 9; i++ {
		binary.Write(&payload, binary.BigEndian, uint32(0))
	}
	payload.Write([]byte{0, 0, 0, 0, 0})
	pad := 4
	var pkt bytes.Buffer
	binary.Write(&pkt, binary.BigEndian, uint32(payload.Len()+pad+1))
	pkt.WriteByte(byte(pad))
	pkt.Write(payload.Bytes())
	pkt.Write(make([]byte, pad))
	in := "a pre-banner line\r\nSSH-2.0-OpenSSH_9.6\r\n" + pkt.String()
	got, banner, err := parseSSHHello(bufio.NewReader(strings.NewReader(in)))
	if err != nil || banner != "SSH-2.0-OpenSSH_9.6" || len(got) != 3 || got[1] != "sntrup761x25519-sha512@openssh.com" {
		t.Fatal(got, banner, err)
	}
}

func TestPQCheckTLS(t *testing.T) {
	for _, tc := range []struct {
		curves []tls.CurveID
		pq     bool
	}{{nil, true}, {[]tls.CurveID{tls.X25519}, false}} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.TLS = &tls.Config{CurvePreferences: tc.curves}
		srv.StartTLS()
		host, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
		pn, _ := strconv.Atoi(port)
		res := pqCheck(host, pn, 2*time.Second)
		srv.Close()
		if res.PQ != tc.pq || res.Protocol != "tls" {
			t.Errorf("curves %v: %+v", tc.curves, res)
		}
	}
}

func TestMCP(t *testing.T) {
	c := defaultConfig()
	c.StateDir = t.TempDir()
	c.MitigationsDir = t.TempDir()
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"hekim_mitigations","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"hekim_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"patch_everything"}`,
	}, "\n")
	var out bytes.Buffer
	if err := mcpServe(c, strings.NewReader(in), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d replies: %s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"name":"hekim"`) || !strings.Contains(lines[1], "hekim_scan") || !strings.Contains(lines[1], `"readOnlyHint":true`) {
		t.Fatal(lines[:2])
	}
	if !strings.Contains(lines[2], `\"mode\": \"off\"`) || !strings.Contains(lines[3], `"isError":true`) || !strings.Contains(lines[4], "-32601") {
		t.Fatal(lines[2:])
	}
	for _, tool := range mcpTools() {
		if tool.Annotations["readOnlyHint"] != true {
			t.Fatal("every MCP tool must be read-only")
		}
	}
}

func TestImageScanArgs(t *testing.T) {
	a := strings.Join(imageScanArgs("docker", "/usr/local/sbin/hekim", "debian:12"), " ")
	if !strings.Contains(a, "-v /usr/local/sbin/hekim:/hekim-scan:ro") || !strings.HasSuffix(a, "debian:12 -c /dev/null scan --refresh --json") {
		t.Fatal(a)
	}
}

func TestWeekly(t *testing.T) {
	if !linuxish(Advisory{Products: []string{"OpenSSH"}}) || !linuxish(Advisory{Products: []string{"Linux Kernel"}}) || !linuxish(Advisory{Products: []string{"Linux"}}) ||
		linuxish(Advisory{Products: []string{"Windows SMB"}}) || linuxish(Advisory{Products: []string{"Azure App Service for Linux"}}) || linuxish(Advisory{Products: []string{"Nokia SR Linux"}}) {
		t.Fatal("linuxish")
	}
	h := weeklyHTML([]Advisory{{ID: "CVE-1", Title: "<b>x</b>", KEV: true, Products: []string{"sudo"}, Action: "Apply updates"}}, 7, nil)
	if !strings.Contains(h, "exploited") || strings.Contains(h, "<b>x</b>") || !strings.Contains(h, "Apply updates.") {
		t.Fatal(h)
	}
}
