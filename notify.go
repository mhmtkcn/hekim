package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	motdBegin = "======== HEKIM: this host needs manual patching ========"
	motdEnd   = "======== end of hekim notice ========"
	motdDFile = "/etc/motd.d/90-hekim"
)

// writeMOTD puts the notice where login shows it. Where pam_motd reads
// /etc/motd.d (Debian, Ubuntu, RHEL 8+, Fedora, SUSE) we own one file
// there; elsewhere we keep a fenced block inside /etc/motd and never touch
// the rest of it. An empty text removes the notice.
func writeMOTD(text string, dry bool) error {
	if dry {
		logf("dry-run: would %s MOTD notice", map[bool]string{true: "clear", false: "write"}[text == ""])
		return nil
	}
	if st, err := os.Stat("/etc/motd.d"); err == nil && st.IsDir() {
		if text == "" {
			err := os.Remove(motdDFile)
			if os.IsNotExist(err) {
				err = nil
			}
			// also clean any block left in /etc/motd by an older setup
			_ = fenceMOTD("/etc/motd", "")
			return err
		}
		return atomicWrite(motdDFile, []byte(motdBegin+"\n"+text+motdEnd+"\n"), 0o644)
	}
	return fenceMOTD("/etc/motd", text)
}

func fenceMOTD(path, text string) error {
	old, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	s := string(old)
	if i := strings.Index(s, motdBegin); i >= 0 {
		if j := strings.Index(s[i:], motdEnd); j >= 0 {
			end := i + j + len(motdEnd)
			if end < len(s) && s[end] == '\n' {
				end++
			}
			s = s[:i] + s[end:]
		}
	}
	if text != "" {
		if s != "" && !strings.HasSuffix(s, "\n") {
			s += "\n"
		}
		s += motdBegin + "\n" + text + motdEnd + "\n"
	}
	if s == string(old) {
		return nil
	}
	return atomicWrite(path, []byte(s), 0o644)
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hekim-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// sendEmail uses SMTP when smtp_host is set (STARTTLS required unless
// turned off; port 465 uses implicit TLS), and the local sendmail
// otherwise.
func sendEmail(c Config, subject, body string) error {
	if len(c.EmailTo) == 0 {
		return nil
	}
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\n", c.EmailFrom)
	fmt.Fprintf(&msg, "To: %s\r\n", strings.Join(c.EmailTo, ", "))
	fmt.Fprintf(&msg, "Subject: %s\r\n", subject)
	fmt.Fprintf(&msg, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&msg, "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n")
	fmt.Fprintf(&msg, "X-Mailer: hekim/%s\r\n\r\n", version)
	msg.WriteString(strings.ReplaceAll(body, "\n", "\r\n"))
	if c.DryRun {
		logf("dry-run: would email %s: %s", strings.Join(c.EmailTo, ","), subject)
		return nil
	}
	if c.SMTPHost == "" {
		cmd := exec.Command("/usr/sbin/sendmail", "-t", "-i")
		cmd.Stdin = &msg
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("sendmail: %v: %s", err, out)
		}
		return nil
	}
	pass, err := readSecret(c.SMTPPassFile)
	if err != nil {
		return fmt.Errorf("smtp password: %v", err)
	}
	addr := net.JoinHostPort(c.SMTPHost, strconv.Itoa(c.SMTPPort))
	tcfg := &tls.Config{ServerName: c.SMTPHost, MinVersion: tls.VersionTLS12}
	var cl *smtp.Client
	if c.SMTPPort == 465 {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 30 * time.Second}, "tcp", addr, tcfg)
		if err != nil {
			return err
		}
		if cl, err = smtp.NewClient(conn, c.SMTPHost); err != nil {
			return err
		}
	} else {
		conn, err := net.DialTimeout("tcp", addr, 30*time.Second)
		if err != nil {
			return err
		}
		if cl, err = smtp.NewClient(conn, c.SMTPHost); err != nil {
			return err
		}
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(tcfg); err != nil {
				return err
			}
		} else if c.SMTPStartTLS {
			cl.Close()
			return fmt.Errorf("%s does not offer STARTTLS (set smtp_starttls = no to allow plaintext)", addr)
		}
	}
	defer cl.Close()
	if c.SMTPUser != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.SMTPUser, pass, c.SMTPHost)); err != nil {
			return err
		}
	}
	if err := cl.Mail(c.EmailFrom); err != nil {
		return err
	}
	for _, to := range c.EmailTo {
		if err := cl.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}
