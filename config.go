package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds everything read from /etc/hekim/hekim.conf.
type Config struct {
	Action         string   // patch | notify
	PatchMode      string   // security | all
	Exclude        []string // glob patterns of packages never touched
	AutoReboot     bool
	RebootWindow   string // "03:00-05:00", local time
	Sources        []string
	CveNowURL      string
	CveNowKeyFile  string
	KEVURL         string
	MinCVSS        float64
	HTTPTimeout    time.Duration
	CommandTimeout time.Duration
	StateDir       string
	MOTD           bool
	EmailTo        []string
	EmailFrom      string
	SMTPHost       string
	SMTPPort       int
	SMTPUser       string
	SMTPPassFile   string
	SMTPStartTLS   bool
	EmailRepeat    time.Duration
	RequirePQ      bool
	Mitigations    string
	WebhookFile    string
	MetricsFile    string
	ScanOnly       bool // read-only scan: no changes, no notifications, no state
	Refresh        bool // scan: refresh package lists first (root only)
	JSON           bool // print the report as JSON
	Quiet          bool // print nothing on stdout
	ScanDays       int
	MitigationsDir string
	SNMPTargets    []string
	SNMPVersion    string
	SNMPCommFile   string
	SNMPUser       string
	SNMPAuthFile   string
	SNMPPrivFile   string
	SNMPEngineID   string
	SNMPBaseOID    string
	DryRun         bool
	WatchDays      int
}

func defaultConfig() Config {
	host, _ := os.Hostname()
	return Config{
		Action:         "notify",
		Mitigations:    "off",
		MitigationsDir: "/etc/hekim/mitigations.d",
		PatchMode:      "security",
		CveNowKeyFile:  "/etc/hekim/cvenow.key",
		Sources:        []string{"cvenow", "kev"},
		CveNowURL:      "https://cve.now",
		KEVURL:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		MinCVSS:        9.0,
		HTTPTimeout:    30 * time.Second,
		CommandTimeout: 2 * time.Hour,
		StateDir:       "/var/lib/hekim",
		MOTD:           true,
		EmailFrom:      "hekim@" + host,
		SMTPPort:       587,
		SMTPStartTLS:   true,
		EmailRepeat:    24 * time.Hour,
		SNMPBaseOID:    "1.3.6.1.4.1.8072.9999.9999.1",
		SNMPVersion:    "3",
		SNMPUser:       "hekim",
		RequirePQ:      true,
		WatchDays:      7,
		ScanDays:       3,
	}
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseBool(v string) (bool, error) {
	switch strings.ToLower(v) {
	case "1", "yes", "true", "on":
		return true, nil
	case "0", "no", "false", "off":
		return false, nil
	}
	return false, fmt.Errorf("not a yes/no value: %q", v)
}

// loadConfig reads a simple "key = value" file. Unknown keys are errors so
// typos do not silently turn a safety setting off.
func loadConfig(path string) (Config, error) {
	c := defaultConfig()
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return c, nil
		}
		return c, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return c, fmt.Errorf("%s:%d: expected key = value", path, n)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if err := c.set(k, v); err != nil {
			return c, fmt.Errorf("%s:%d: %s: %v", path, n, k, err)
		}
	}
	if err := sc.Err(); err != nil {
		return c, err
	}
	return c, c.validate()
}

func (c *Config) set(k, v string) error {
	var err error
	switch k {
	case "action":
		c.Action = strings.ToLower(v)
	case "patch_mode":
		c.PatchMode = strings.ToLower(v)
		if c.PatchMode == "none" { // 1.0 spelling of notify-only
			c.Action, c.PatchMode = "notify", "security"
		}
	case "exclude":
		c.Exclude = splitList(v)
	case "auto_reboot":
		c.AutoReboot, err = parseBool(v)
	case "reboot_window":
		c.RebootWindow = v
	case "sources":
		c.Sources = splitList(strings.ToLower(v))
	case "cvenow_url":
		c.CveNowURL = strings.TrimRight(v, "/")
	case "cvenow_api_key_file":
		c.CveNowKeyFile = v
	case "kev_url":
		c.KEVURL = v
	case "min_cvss":
		c.MinCVSS, err = strconv.ParseFloat(v, 64)
	case "http_timeout":
		c.HTTPTimeout, err = time.ParseDuration(v)
	case "command_timeout":
		c.CommandTimeout, err = time.ParseDuration(v)
	case "state_dir":
		c.StateDir = v
	case "motd":
		c.MOTD, err = parseBool(v)
	case "email_to":
		c.EmailTo = splitList(v)
	case "email_from":
		c.EmailFrom = v
	case "smtp_host":
		c.SMTPHost = v
	case "smtp_port":
		c.SMTPPort, err = strconv.Atoi(v)
	case "smtp_user":
		c.SMTPUser = v
	case "smtp_password_file":
		c.SMTPPassFile = v
	case "smtp_starttls":
		c.SMTPStartTLS, err = parseBool(v)
	case "email_repeat":
		c.EmailRepeat, err = time.ParseDuration(v)
	case "snmp_targets":
		c.SNMPTargets = splitList(v)
	case "snmp_community_file":
		c.SNMPCommFile = v
	case "snmp_version":
		c.SNMPVersion = strings.TrimPrefix(strings.ToLower(v), "v")
	case "snmp_user":
		c.SNMPUser = v
	case "snmp_auth_password_file":
		c.SNMPAuthFile = v
	case "snmp_priv_password_file":
		c.SNMPPrivFile = v
	case "snmp_engine_id":
		c.SNMPEngineID = v
	case "mitigations":
		c.Mitigations = strings.ToLower(v)
	case "webhook_file":
		c.WebhookFile = v
	case "metrics_file":
		c.MetricsFile = v
	case "mitigations_dir":
		c.MitigationsDir = v
	case "require_pq":
		c.RequirePQ, err = parseBool(v)
	case "snmp_base_oid":
		c.SNMPBaseOID = strings.TrimPrefix(v, ".")
	case "dry_run":
		c.DryRun, err = parseBool(v)
	case "watch_days":
		c.WatchDays, err = strconv.Atoi(v)
	default:
		return fmt.Errorf("unknown setting")
	}
	return err
}

func (c *Config) validate() error {
	switch c.Action {
	case "patch", "notify":
	default:
		return fmt.Errorf("action must be patch or notify")
	}
	switch c.Mitigations {
	case "off", "notify", "auto":
	default:
		return fmt.Errorf("mitigations must be off, notify or auto")
	}
	switch c.PatchMode {
	case "security", "all":
	default:
		return fmt.Errorf("patch_mode must be security or all")
	}
	for _, s := range c.Sources {
		if s != "cvenow" && s != "kev" {
			return fmt.Errorf("sources: unknown source %q (use cvenow, kev)", s)
		}
	}
	for _, p := range c.Exclude {
		if _, err := filepath.Match(p, "x"); err != nil {
			return fmt.Errorf("exclude: bad pattern %q", p)
		}
	}
	if c.AutoReboot && c.RebootWindow != "" {
		if _, _, err := parseWindow(c.RebootWindow); err != nil {
			return fmt.Errorf("reboot_window: %v", err)
		}
	}
	if len(c.SNMPTargets) > 0 {
		switch c.SNMPVersion {
		case "3":
			if c.SNMPAuthFile == "" || c.SNMPPrivFile == "" {
				return fmt.Errorf("SNMPv3 needs snmp_auth_password_file and snmp_priv_password_file")
			}
		case "2c":
			if c.RequirePQ {
				return fmt.Errorf("snmp_version = 2c sends traps unencrypted; use snmp_version = 3, or set require_pq = no")
			}
			if c.SNMPCommFile == "" {
				return fmt.Errorf("snmp_version = 2c needs snmp_community_file")
			}
		default:
			return fmt.Errorf("snmp_version must be 3 or 2c")
		}
		if c.SNMPEngineID != "" {
			if _, err := parseEngineID(c.SNMPEngineID); err != nil {
				return err
			}
		}
		if _, err := parseOID(c.SNMPBaseOID); err != nil {
			return fmt.Errorf("snmp_base_oid: %v", err)
		}
	}
	if len(c.EmailTo) > 0 && c.SMTPHost == "" {
		if _, err := os.Stat("/usr/sbin/sendmail"); err != nil {
			return fmt.Errorf("email_to set but no smtp_host and no /usr/sbin/sendmail")
		}
	}
	return nil
}

// parseWindow turns "03:00-05:00" into minutes after midnight.
func parseWindow(w string) (int, int, error) {
	a, b, ok := strings.Cut(w, "-")
	if !ok {
		return 0, 0, fmt.Errorf("want HH:MM-HH:MM")
	}
	p := func(s string) (int, error) {
		t, err := time.Parse("15:04", strings.TrimSpace(s))
		if err != nil {
			return 0, err
		}
		return t.Hour()*60 + t.Minute(), nil
	}
	s, err := p(a)
	if err != nil {
		return 0, 0, err
	}
	e, err := p(b)
	return s, e, err
}

func inWindow(w string, now time.Time) bool {
	if w == "" {
		return true
	}
	s, e, err := parseWindow(w)
	if err != nil {
		return false
	}
	m := now.Hour()*60 + now.Minute()
	if s <= e {
		return m >= s && m < e
	}
	return m >= s || m < e // window crosses midnight
}

func readSecret(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (c *Config) excluded(pkg string) bool {
	for _, p := range c.Exclude {
		if ok, _ := filepath.Match(p, pkg); ok {
			return true
		}
	}
	return false
}
