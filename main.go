// Hekim keeps Linux hosts patched. Twice a day it reads critical CVE
// feeds, installs the security updates the distribution has published,
// and tells people (login banner, email, SNMP trap) about anything it
// could not fix on its own.
//
// Copyright (c) 2026, Mehmet Akcin. BSD 3-Clause License.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const version = "1.4.0"

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s hekim: %s\n", time.Now().Format("2006-01-02T15:04:05Z07:00"), fmt.Sprintf(format, a...))
}

// Item is one thing a human has to look at.
type Item struct {
	Kind      string `json:"kind"` // failed | held | nofix | reboot | error | available
	Package   string `json:"package,omitempty"`
	CVE       string `json:"cve,omitempty"`
	Detail    string `json:"detail"`
	Exploited bool   `json:"exploited,omitempty"`
}

func (i Item) String() string {
	var b strings.Builder
	b.WriteString(map[string]string{
		"failed": "PATCH FAILED", "held": "HELD BACK", "nofix": "CHECK CVE",
		"reboot": "REBOOT", "error": "ERROR", "available": "UPDATE READY",
		"mitigation": "MITIGATION READY", "mitigated": "MITIGATED",
	}[i.Kind])
	if i.CVE != "" {
		b.WriteString(" " + i.CVE)
	}
	if i.Package != "" {
		b.WriteString(" [" + i.Package + "]")
	}
	b.WriteString(": " + i.Detail)
	return b.String()
}

// Watch is a critical CVE that matched an installed package.
type Watch struct {
	Title    string    `json:"title"`
	Source   string    `json:"source"`
	KEV      bool      `json:"kev"`
	Packages []string  `json:"packages"`
	First    time.Time `json:"first"`
	Action   string    `json:"action,omitempty"` // CISA's required action, for people
	Links    []string  `json:"links,omitempty"`  // vendor advisories / upstream patches
}

type State struct {
	LastRun       time.Time            `json:"last_run"`
	LastFeedCheck time.Time            `json:"last_feed_check"`
	Items         []Item               `json:"items"`
	Watch         map[string]*Watch    `json:"watch"`
	Acked         map[string]time.Time `json:"acked"`
	Applied       map[string]Applied   `json:"applied,omitempty"` // active mitigations by rule name
	Fixes         []Fix                `json:"fixes,omitempty"`   // how long critical CVEs stayed open
	LastPatched   time.Time            `json:"last_patched,omitempty"`
	EmailHash     string               `json:"email_hash"`
	EmailAt       time.Time            `json:"email_at"`
	Pending       bool                 `json:"pending"`
}

func loadState(dir string) *State {
	s := &State{Watch: map[string]*Watch{}, Acked: map[string]time.Time{}}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		_ = json.Unmarshal(b, s)
	}
	if s.Watch == nil {
		s.Watch = map[string]*Watch{}
	}
	if s.Acked == nil {
		s.Acked = map[string]time.Time{}
	}
	if s.Applied == nil {
		s.Applied = map[string]Applied{}
	}
	return s
}

func (s *State) save(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return atomicWrite(filepath.Join(dir, "state.json"), b, 0o640)
}

func lock(dir string) (*os.File, error) {
	path := "/run/hekim.lock"
	if _, err := os.Stat("/run"); err != nil {
		path = filepath.Join(dir, "lock")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another hekim run is in progress")
	}
	return f, nil
}

func usage() {
	fmt.Fprintf(os.Stderr, `hekim %s - keeps Linux hosts patched against critical CVEs

usage: hekim [-c /etc/hekim/hekim.conf] [-dry-run] <command>

commands:
  scan [--json] [--refresh] [--days N]
               read-only check: which exploited or critical CVEs touch
               this server right now. No root, no install, changes nothing
  scan image NAME [--json]
               the same check inside a container image (experimental;
               needs docker or podman)
  pq [--json]  check whether services on this server offer post-quantum
               key exchange (TLS with ML-KEM, SSH with mlkem768/sntrup761)
  run          check feeds, then patch or only notify, as 'action' says
               (this is what the timer runs twice a day)
  apply        install the pending updates now, even when action = notify
  status [--json]
               show the last report
  report [--html FILE] [--badge FILE] [--json] [report.json ...]
               report card for this host, or a fleet report from the
               report.json files of many hosts
  mcp          read-only Model Context Protocol server on stdin/stdout,
               for AI assistants and agents
  weekly [--html FILE] [--days N]
               page of critical and exploited CVEs in Linux software from
               the last N days (default 7)
  ack CVE-ID   stop reminding about a CVE you have checked by hand
  test-notify  send a test email and SNMP trap
  snmp-info    show the SNMPv3 engine ID and the line for snmptrapd.conf
  mitigate list | apply NAME | revert NAME
               manage the mitigation rules in /etc/hekim/mitigations.d
  check-config validate the configuration file
  version      print the version

Hekim is provided as is, without warranty of any kind. Automatic patching
and mitigations change your servers; you use them at your own risk.
See DISCLAIMER.md.
`, version)
}

func main() {
	cfgPath := flag.String("c", "/etc/hekim/hekim.conf", "configuration file")
	dry := flag.Bool("dry-run", false, "show what would change, change nothing")
	flag.Usage = usage
	flag.Parse()
	cmd := flag.Arg(0)
	if cmd == "version" {
		fmt.Println("hekim", version)
		return
	}
	if cmd == "" || cmd == "help" {
		usage()
		os.Exit(2)
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		readOnly := cmd == "scan" || cmd == "pq" || cmd == "report" || cmd == "mcp" || cmd == "weekly"
		if !(readOnly && os.IsPermission(errors.Unwrap(err))) && !(readOnly && os.IsPermission(err)) {
			logf("config: %v", err)
			os.Exit(1)
		}
		logf("config %s not readable; using defaults for this read-only command", *cfgPath)
		cfg = defaultConfig()
	}
	sub := flag.NewFlagSet(cmd, flag.ExitOnError)
	asJSON := sub.Bool("json", false, "print JSON")
	refresh := sub.Bool("refresh", false, "scan: refresh package lists first (root only)")
	days := sub.Int("days", 0, "scan: how many days of feed entries to read (3 without a cve.now key, up to 89 with one)")
	htmlOut := sub.String("html", "", "report: write an HTML report card to this file")
	badgeOut := sub.String("badge", "", "report: write an SVG badge to this file")
	rest := flag.Args()[1:]
	if cmd == "scan" && len(rest) > 0 && rest[0] == "image" {
		if len(rest) < 2 {
			logf("usage: hekim scan image NAME [--json]")
			os.Exit(2)
		}
		img := rest[1]
		sub.Parse(rest[2:])
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(scanImage(ctx, img, *asJSON))
	}
	if cmd != "ack" && cmd != "mitigate" {
		sub.Parse(rest)
		rest = sub.Args()
	}
	if *dry {
		cfg.DryRun = true
	}
	switch cmd {
	case "check-config":
		fmt.Println("configuration OK")
	case "scan":
		cfg.ScanOnly, cfg.JSON, cfg.Refresh = true, *asJSON, *refresh
		if *days > 0 {
			cfg.ScanDays = *days
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(run(ctx, cfg))
	case "pq":
		os.Exit(pqCmd(*asJSON))
	case "mcp":
		if err := mcpServe(cfg, os.Stdin, os.Stdout); err != nil {
			logf("mcp: %v", err)
			os.Exit(1)
		}
	case "report":
		os.Exit(reportCmd(cfg, rest, *htmlOut, *badgeOut, *asJSON))
	case "weekly":
		d := *days
		if d == 0 {
			d = 7
		}
		os.Exit(weeklyCmd(cfg, *htmlOut, d))
	case "status":
		if *asJSON {
			b, err := os.ReadFile(filepath.Join(cfg.StateDir, "report.json"))
			if err != nil {
				fmt.Println("{}")
				os.Exit(1)
			}
			os.Stdout.Write(b)
			return
		}
		b, err := os.ReadFile(filepath.Join(cfg.StateDir, "report.txt"))
		if err != nil {
			fmt.Println("no report yet; run: hekim run")
			os.Exit(1)
		}
		os.Stdout.Write(b)
	case "ack":
		id := ""
		if len(rest) > 0 {
			id = strings.ToUpper(rest[0])
		}
		if !strings.HasPrefix(id, "CVE-") {
			logf("usage: hekim ack CVE-YYYY-NNNN")
			os.Exit(2)
		}
		s := loadState(cfg.StateDir)
		s.Acked[id] = time.Now()
		delete(s.Watch, id)
		if err := s.save(cfg.StateDir); err != nil {
			logf("%v", err)
			os.Exit(1)
		}
		fmt.Printf("%s acknowledged; it will clear from the notice on the next run\n", id)
	case "snmp-info":
		id := hex.EncodeToString(engineID(cfg))
		fmt.Printf("SNMP version:   %s\nEngine ID:      0x%s\nUser:           %s\nAuthentication: SHA-512 (usmHMAC384SHA512AuthProtocol)\nPrivacy:        AES-256\n\n", cfg.SNMPVersion, id, cfg.SNMPUser)
		fmt.Printf("For net-snmp's snmptrapd.conf (5.9 or later):\n  createUser -e 0x%s %s SHA-512 <auth password> AES-256 <priv password>\n  authUser log,execute %s priv\n", id, cfg.SNMPUser, cfg.SNMPUser)
	case "test-notify":
		host, _ := os.Hostname()
		err1 := sendEmail(cfg, "[hekim] test from "+host, "This is a test message from hekim on "+host+".\n")
		err2 := trap(cfg, Trap{Pending: false, Host: host, Summary: "hekim test notification"})
		err3 := sendHooks(cfg, Report{Host: host, Grade: "A", Score: 100, Checked: time.Now()}, "hekim test notification", false)
		if err1 != nil || err2 != nil || err3 != nil {
			logf("email: %v, snmp: %v, webhooks: %v", err1, err2, err3)
			os.Exit(1)
		}
		fmt.Println("test email, trap and webhooks sent (where configured)")
	case "mitigate":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(mitigateCmd(ctx, cfg, rest))
	case "run", "apply":
		if cmd == "apply" {
			cfg.Action = "patch" // a person asked for it, so patch this once
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(run(ctx, cfg))
	default:
		usage()
		os.Exit(2)
	}
}

func engineID(c Config) []byte {
	if c.SNMPEngineID != "" {
		if id, err := parseEngineID(c.SNMPEngineID); err == nil {
			return id
		}
	}
	host, _ := os.Hostname()
	return defaultEngineID(host)
}

func trap(c Config, t Trap) error {
	if len(c.SNMPTargets) == 0 {
		return nil
	}
	if c.DryRun {
		logf("dry-run: would send SNMPv%s trap (pending=%v) to %s", c.SNMPVersion, t.Pending, strings.Join(c.SNMPTargets, ","))
		return nil
	}
	var pkt []byte
	if c.SNMPVersion == "2c" {
		comm, err := readSecret(c.SNMPCommFile)
		if err != nil {
			return err
		}
		pkt = buildTrap(comm, c.SNMPBaseOID, t, newReqID(), uptimeTicks())
	} else {
		ap, err := readSecret(c.SNMPAuthFile)
		if err != nil {
			return err
		}
		pp, err := readSecret(c.SNMPPrivFile)
		if err != nil {
			return err
		}
		u, err := newV3User(c.SNMPUser, ap, pp, engineID(c))
		if err != nil {
			return err
		}
		if pkt, err = buildTrapV3(u, nextBoots(c.StateDir), 0, c.SNMPBaseOID, t, newReqID(), uptimeTicks()); err != nil {
			return err
		}
	}
	return sendTraps(c.SNMPTargets, pkt)
}

// feedWindow decides how far back to read. Anonymous cve.now reaches
// three days, a free key ninety.
func feedWindow(last time.Time, haveKey bool, now time.Time) time.Time {
	reach := 71 * time.Hour
	if haveKey {
		reach = 89 * 24 * time.Hour
	}
	earliest := now.Add(-reach)
	if last.IsZero() || last.Before(earliest) {
		return earliest
	}
	return last.Add(-time.Hour) // overlap so nothing falls between runs
}

func run(ctx context.Context, c Config) int {
	now := time.Now()
	var st *State
	if c.ScanOnly {
		// A scan changes nothing: no patching, no mitigations, no login
		// notice, no notifications, no state written, no root needed.
		c.Action, c.Mitigations, c.MOTD = "notify", "off", false
		c.DryRun = true
		st = &State{Watch: map[string]*Watch{}, Acked: map[string]time.Time{}, Applied: map[string]Applied{}}
		if old := loadState(c.StateDir); old != nil {
			st.Acked = old.Acked
		}
		days := c.ScanDays
		if days < 1 {
			days = 3
		}
		st.LastFeedCheck = now.Add(-time.Duration(days) * 24 * time.Hour)
	} else {
		if os.Geteuid() != 0 && !c.DryRun {
			logf("must run as root (or use -dry-run, or 'hekim scan' for a read-only check)")
			return 1
		}
		if err := os.MkdirAll(c.StateDir, 0o750); err != nil {
			logf("%v", err)
			return 1
		}
		lk, err := lock(c.StateDir)
		if err != nil {
			logf("%v", err)
			return 1
		}
		defer lk.Close()
		st = loadState(c.StateDir)
	}
	host, _ := os.Hostname()
	osr := readOSRelease()
	r := &Runner{Timeout: c.CommandTimeout, DryRun: c.DryRun,
		Env: []string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "LC_ALL=C"}}
	var items []Item
	add := func(i Item) { items = append(items, i); logf("%s", i) }

	pm, err := detectPM(r)
	if err != nil {
		add(Item{Kind: "error", Detail: err.Error()})
		return finish(ctx, c, st, host, osr, nil, items, false)
	}
	logf("hekim %s on %s (%s), package manager %s, action %s, scope %s, mitigations %s", version, host, osr.Pretty, pm.Name(), c.Action, c.PatchMode, c.Mitigations)
	if c.Action == "patch" || c.Mitigations == "auto" {
		logf("CAUTION: automatic changes are enabled (action=%s, mitigations=%s). Provided as is, without warranty; see DISCLAIMER.md", c.Action, c.Mitigations)
	}

	switch {
	case !c.ScanOnly:
		if err := pm.Refresh(ctx); err != nil {
			add(Item{Kind: "error", Detail: "refreshing package lists failed: " + err.Error()})
		}
	case c.Refresh && os.Geteuid() == 0:
		// a scan may refresh package lists (harmless metadata) but nothing else
		r.DryRun = false
		if err := pm.Refresh(ctx); err != nil {
			logf("refreshing package lists failed: %v", err)
		}
		r.DryRun = true
	}
	installedList, err := pm.Installed(ctx)
	if err != nil {
		add(Item{Kind: "error", Detail: "listing installed packages failed: " + err.Error()})
	}
	installed := map[string]bool{}
	for _, p := range installedList {
		installed[p] = true
	}

	// 1. Read the outside world.
	key, _ := readSecret(c.CveNowKeyFile)
	since := feedWindow(st.LastFeedCheck, key != "", now)
	hc := newHTTP(c.HTTPTimeout, c.RequirePQ)
	var advs []Advisory
	feedsOK := true
	for _, src := range c.Sources {
		var a []Advisory
		var err error
		switch src {
		case "cvenow":
			a, err = fetchCveNow(ctx, hc, c.CveNowURL, key, since, c.MinCVSS)
		case "kev":
			a, err = fetchKEV(ctx, hc, c.KEVURL, since)
		}
		if err != nil {
			feedsOK = false
			add(Item{Kind: "error", Detail: fmt.Sprintf("feed %s unreachable: %v%s", src, err, pqHint(c, err))})
			continue
		}
		logf("feed %s: %d critical entries since %s", src, len(a), since.Format(time.RFC3339))
		advs = append(advs, a...)
	}
	if feedsOK {
		st.LastFeedCheck = now
	}
	for _, a := range advs {
		if _, acked := st.Acked[a.ID]; acked {
			continue
		}
		hits := matchInstalled(a, installed, installedList)
		if len(hits) == 0 {
			continue
		}
		w := st.Watch[a.ID]
		if w == nil {
			w = &Watch{Title: a.Title, Source: a.Source, First: now}
			st.Watch[a.ID] = w
			logf("critical %s (%s%s) touches installed %s", a.ID, a.Source, map[bool]string{true: ", exploited in the wild", false: ""}[a.KEV], strings.Join(hits, ", "))
		}
		w.KEV = w.KEV || a.KEV
		w.Packages = uniq(append(w.Packages, hits...))
		if a.Action != "" {
			w.Action = a.Action
		}
		w.Links = uniq(append(w.Links, a.Links...))
	}

	// 2. Patch.
	before, err := pm.Pending(ctx)
	if err != nil {
		add(Item{Kind: "error", Detail: "listing updates failed: " + err.Error()})
	}
	pendingSet := map[string]bool{}
	for _, u := range before {
		pendingSet[u.Name] = true
	}
	var targeted []string
	for _, w := range st.Watch {
		for _, p := range w.Packages {
			if pendingSet[p] && !c.excluded(p) {
				targeted = append(targeted, p)
			}
		}
	}
	targeted = uniq(targeted)
	var applyErr error
	switch {
	case c.Action == "notify":
		logf("action is notify: reporting updates, installing nothing")
	case c.PatchMode == "security":
		applyErr = pm.ApplySecurity(ctx, c.Exclude)
		if err := pm.ApplyPackages(ctx, targeted); err != nil && applyErr == nil {
			applyErr = err
		}
	case c.PatchMode == "all":
		applyErr = pm.ApplyAll(ctx, c.Exclude)
	}
	if applyErr != nil {
		add(Item{Kind: "error", Detail: "package manager reported a failure: " + applyErr.Error()})
	} else if c.Action == "patch" && len(before) > 0 && !c.DryRun {
		st.LastPatched = now
	}

	// 3. Check what is still open.
	after := before
	if c.Action == "patch" && !c.DryRun {
		if after, err = pm.Pending(ctx); err != nil {
			add(Item{Kind: "error", Detail: "listing updates after patching failed: " + err.Error()})
		}
	}
	// Which watched CVEs each package fixes, so reports say why it matters.
	pkgCVEs := map[string][]string{}
	for id, w := range st.Watch {
		for _, p := range w.Packages {
			pkgCVEs[p] = append(pkgCVEs[p], id)
		}
	}
	kevPkg := map[string]bool{}
	for _, w := range st.Watch {
		if w.KEV {
			for _, p := range w.Packages {
				kevPkg[p] = true
			}
		}
	}
	stillPending := map[string]bool{}
	for _, u := range after {
		stillPending[u.Name] = true
		security := u.Security || !pm.SecurityMetadata()
		if !security && !contains(targeted, u.Name) && !(c.Action == "notify" && c.PatchMode == "all") {
			continue
		}
		cve := strings.Join(uniq(pkgCVEs[u.Name]), ",")
		kind := "security update"
		if !security {
			kind = "update"
		}
		switch {
		case c.excluded(u.Name):
			add(Item{Kind: "held", Package: u.Name, CVE: cve, Exploited: kevPkg[u.Name], Detail: kind + " available but the package is on the exclude list"})
		case c.Action == "notify":
			add(Item{Kind: "available", Package: u.Name, CVE: cve, Exploited: kevPkg[u.Name], Detail: kind + " waiting; install with: sudo hekim apply"})
		case c.DryRun:
			add(Item{Kind: "held", Package: u.Name, CVE: cve, Exploited: kevPkg[u.Name], Detail: "would be installed (dry run)"})
		default:
			add(Item{Kind: "failed", Package: u.Name, CVE: cve, Exploited: kevPkg[u.Name], Detail: kind + " is still not installed after patching"})
		}
	}

	ids := make([]string, 0, len(st.Watch))
	for id := range st.Watch {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	mitigated := map[string]bool{}
	for _, a := range st.Applied {
		mitigated[a.CVE] = true
	}
	fixed := map[string]bool{}
	var noFix []string
	for _, id := range ids {
		w := st.Watch[id]
		// A CVE with an active mitigation stays watched until it is fixed,
		// so the mitigation is never forgotten.
		if now.Sub(w.First) > time.Duration(c.WatchDays)*24*time.Hour && !mitigated[id] {
			delete(st.Watch, id)
			continue
		}
		state := pm.CVE(ctx, id)
		if state == CVEFixed {
			logf("%s: distro reports fixed or not affected", id)
			fixed[id] = true
			if !c.ScanOnly {
				st.Fixes = append(st.Fixes, Fix{CVE: id, Hours: now.Sub(w.First).Hours(), At: now})
				if len(st.Fixes) > 100 {
					st.Fixes = st.Fixes[len(st.Fixes)-100:]
				}
			}
			delete(st.Watch, id)
			continue
		}
		open := false
		for _, p := range w.Packages {
			if stillPending[p] {
				open = true
			}
		}
		if open || state == CVEPending {
			continue // already reported above as failed or held
		}
		// Where the distribution can't say whether a CVE is fixed (Debian,
		// Alpine, Arch), only exploited ones become items; otherwise every
		// critical kernel CVE of the week would land on every host.
		if state == CVEUnknown && !w.KEV {
			logf("%s: critical, distribution fix status unknown, not exploited; not reported", id)
			continue
		}
		exploited := ""
		if w.KEV {
			exploited = " Exploited in the wild."
		}
		if len(w.Links) == 0 && contains(c.Sources, "cvenow") && len(noFix) < 10 {
			var full cnEntry
			if err := getJSON(ctx, hc, c.CveNowURL+"/api/v1/entries/"+id, key, &full); err == nil {
				w.Links = full.advisory().Links
			}
		}
		extra := ""
		if w.Action != "" {
			extra += " CISA says: " + trimTitle(w.Action) + "."
		}
		if len(w.Links) > 0 {
			extra += " Vendor advisory or upstream fix: " + strings.Join(w.Links, " ")
		}
		noFix = append(noFix, id)
		add(Item{Kind: "nofix", CVE: id, Package: strings.Join(w.Packages, ","), Exploited: w.KEV,
			Detail: fmt.Sprintf("%s.%s The distribution has no update for it yet.%s Once the installed version is fixed or mitigated, run: hekim ack %s", trimTitle(w.Title), exploited, extra, id)})
	}

	for _, i := range runMitigations(ctx, c, st, r, noFix, fixed) {
		add(i)
	}

	reboot := pm.RebootRequired(ctx)
	if reboot {
		if c.AutoReboot && inWindow(c.RebootWindow, now) {
			if err := scheduleReboot(ctx, r); err != nil {
				add(Item{Kind: "reboot", Detail: "reboot needed; scheduling it failed: " + err.Error()})
			} else {
				logf("reboot scheduled in 5 minutes")
				reboot = false
			}
		} else {
			add(Item{Kind: "reboot", Detail: "updates are installed but only take effect after a reboot (kernel or core libraries)"})
		}
	}
	return finish(ctx, c, st, host, osr, pm, items, reboot)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func trimTitle(t string) string {
	t = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(t), "."))
	if len(t) > 140 {
		t = t[:137] + "..."
	}
	if t == "" {
		t = "Critical vulnerability"
	}
	return t
}

func scheduleReboot(ctx context.Context, r *Runner) error {
	if have("shutdown") {
		_, err := r.Change(ctx, nil, "shutdown", "-r", "+5", "hekim: rebooting to finish security updates")
		return err
	}
	if r.DryRun {
		return nil
	}
	return exec.Command("sh", "-c", "sleep 300 && reboot").Start()
}

func finish(ctx context.Context, c Config, st *State, host string, osr OSRelease, pm PM, items []Item, reboot bool) int {
	now := time.Now()
	pmName := "none"
	if pm != nil {
		pmName = pm.Name()
	}
	sort.SliceStable(items, func(a, b int) bool { return items[a].String() < items[b].String() })
	var lines []string
	for _, i := range items {
		lines = append(lines, i.String())
	}

	sc, grade, exploited := score(items)
	rep := Report{Host: host, OS: osr.Pretty, PackageManager: pmName, Version: version, Checked: now,
		Action: c.Action, Scope: c.PatchMode, Items: items, Reboot: reboot, Exploited: exploited,
		Score: sc, Grade: grade, Mitigations: len(st.Applied), LastPatched: st.LastPatched}
	if rep.Items == nil {
		rep.Items = []Item{}
	}
	if len(st.Fixes) > 0 {
		rep.MedianHoursToFix, rep.FixesMeasured = median(st.Fixes), len(st.Fixes)
	}
	lastReport = rep

	var b strings.Builder
	fmt.Fprintf(&b, "Host:    %s (%s, %s)\n", host, osr.Pretty, pmName)
	mode := fmt.Sprintf("action=%s, scope=%s", c.Action, c.PatchMode)
	if c.ScanOnly {
		mode = "read-only scan"
	}
	fmt.Fprintf(&b, "Checked: %s by hekim %s, %s\n", now.Format("2006-01-02 15:04 MST"), version, mode)
	fmt.Fprintf(&b, "Grade:   %s · %d/100, %d exploited still open\n", grade, sc, exploited)
	if len(lines) == 0 {
		b.WriteString("Status:  OK, nothing needs attention\n")
	} else {
		fmt.Fprintf(&b, "Status:  %d item(s) need a person\n\n", len(lines))
		for n, l := range lines {
			fmt.Fprintf(&b, " %d. %s\n", n+1, l)
		}
		switch {
		case c.ScanOnly:
			b.WriteString("\nThis was a read-only scan; nothing was changed. Install the waiting updates with your package manager, or install Hekim to keep watching.\n")
		case c.Action == "notify":
			b.WriteString("\nThis host is set to notify only. To install the waiting updates now: sudo hekim apply\n")
		}
		if !c.ScanOnly {
			b.WriteString("\nFix the items above, then run 'hekim run' to clear this notice.\nDetails: 'hekim status' and the system journal (journalctl -u hekim).\n")
		}
	}
	report := b.String()
	if !c.Quiet {
		if c.JSON {
			out, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(out))
		} else {
			fmt.Print(report)
		}
	}
	pending := len(lines) > 0
	code := 0
	if pending {
		code = 2
	}
	if c.ScanOnly {
		return code
	}

	_ = os.WriteFile(filepath.Join(c.StateDir, "report.txt"), []byte(report), 0o644)
	if js, err := json.MarshalIndent(rep, "", "  "); err == nil {
		_ = os.WriteFile(filepath.Join(c.StateDir, "report.json"), js, 0o644)
	}
	if err := writeMetrics(c, rep); err != nil {
		logf("metrics: %v", err)
	}
	if c.MOTD {
		motd := ""
		if pending {
			motd = shortReport(report, 15)
		}
		if err := writeMOTD(motd, c.DryRun); err != nil {
			logf("motd: %v", err)
		}
	}

	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	hash := hex.EncodeToString(sum[:])
	t := Trap{Pending: pending, Host: host, Outstanding: len(lines), Reboot: reboot}
	switch {
	case pending:
		t.Summary = strings.Join(lines, "; ")
		if err := trap(c, t); err != nil {
			logf("%v", err)
		}
		if hash != st.EmailHash || now.Sub(st.EmailAt) >= c.EmailRepeat {
			subj := fmt.Sprintf("[hekim] %s: %d item(s) need manual patching", host, len(lines))
			errMail := sendEmail(c, subj, report)
			if errMail != nil {
				logf("email: %v%s", errMail, pqHint(c, errMail))
			}
			errHook := sendHooks(c, rep, report, true)
			if errHook != nil {
				logf("webhooks: %v", errHook)
			}
			if (errMail == nil || errHook == nil) && !c.DryRun {
				st.EmailHash, st.EmailAt = hash, now
			}
		}
	case st.Pending: // just cleared
		t.Summary = "all items resolved"
		if err := trap(c, t); err != nil {
			logf("%v", err)
		}
		if err := sendEmail(c, "[hekim] "+host+": all clear", report); err != nil {
			logf("email: %v", err)
		}
		if err := sendHooks(c, rep, report, false); err != nil {
			logf("webhooks: %v", err)
		}
		st.EmailHash = ""
	}

	st.Items, st.Pending, st.LastRun = items, pending, now
	if !c.DryRun {
		if err := st.save(c.StateDir); err != nil {
			logf("state: %v", err)
		}
	}
	return code
}

// shortReport keeps the login notice readable when many updates wait:
// the first n items, then a pointer to the full list.
func shortReport(report string, n int) string {
	var out []string
	items := 0
	for _, l := range strings.Split(report, "\n") {
		t := strings.TrimSpace(l)
		if len(t) > 2 && t[0] >= '0' && t[0] <= '9' && strings.Contains(t[:4], ".") {
			items++
			if items > n {
				continue
			}
		}
		out = append(out, l)
	}
	if items > n {
		for i, l := range out {
			if strings.HasPrefix(strings.TrimSpace(l), "This host") || strings.HasPrefix(strings.TrimSpace(l), "Fix the items") {
				extra := fmt.Sprintf(" ... and %d more: run 'hekim status' for the full list", items-n)
				out = append(out[:i-1], append([]string{extra, ""}, out[i:]...)...)
				break
			}
		}
	}
	return strings.Join(out, "\n")
}

// pqHint explains a failed handshake when require_pq is the likely cause.
func pqHint(c Config, err error) string {
	if c.RequirePQ && err != nil && strings.Contains(err.Error(), "handshake") {
		return " (the server may not support post-quantum TLS with ML-KEM; Hekim requires it because require_pq = yes)"
	}
	return ""
}

func reportCmd(c Config, files []string, htmlOut, badgeOut string, asJSON bool) int {
	if len(files) == 0 {
		files = []string{filepath.Join(c.StateDir, "report.json")}
	}
	rs, err := loadReports(files)
	if err != nil {
		logf("%v (run 'hekim run' first, or pass report.json files from your hosts)", err)
		return 1
	}
	if htmlOut != "" {
		if err := os.WriteFile(htmlOut, []byte(reportHTML(rs)), 0o644); err != nil {
			logf("%v", err)
			return 1
		}
		fmt.Println("wrote", htmlOut)
	}
	if badgeOut != "" {
		if len(rs) != 1 {
			logf("--badge needs exactly one report")
			return 1
		}
		if err := os.WriteFile(badgeOut, []byte(badgeSVG(rs[0])), 0o644); err != nil {
			logf("%v", err)
			return 1
		}
		fmt.Println("wrote", badgeOut)
	}
	if asJSON || (htmlOut == "" && badgeOut == "") {
		for _, r := range rs {
			if asJSON {
				b, _ := json.MarshalIndent(r, "", "  ")
				fmt.Println(string(b))
				continue
			}
			fmt.Printf("%-28s grade %s · %3d   exploited open %d   items %d   checked %s\n", r.Host, r.Grade, r.Score, r.Exploited, len(r.Items), ago(r.Checked))
		}
	}
	return 0
}
