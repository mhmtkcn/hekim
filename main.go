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

const version = "1.3.0"

func logf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s hekim: %s\n", time.Now().Format("2006-01-02T15:04:05Z07:00"), fmt.Sprintf(format, a...))
}

// Item is one thing a human has to look at.
type Item struct {
	Kind    string `json:"kind"` // failed | held | nofix | reboot | error | available
	Package string `json:"package,omitempty"`
	CVE     string `json:"cve,omitempty"`
	Detail  string `json:"detail"`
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
  run          check feeds, then patch or only notify, as 'action' says
               (this is what the timer runs twice a day)
  apply        install the pending updates now, even when action = notify
  status       show the last report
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
		logf("config: %v", err)
		os.Exit(1)
	}
	if *dry {
		cfg.DryRun = true
	}
	switch cmd {
	case "check-config":
		fmt.Println("configuration OK")
	case "status":
		b, err := os.ReadFile(filepath.Join(cfg.StateDir, "report.txt"))
		if err != nil {
			fmt.Println("no report yet; run: hekim run")
			os.Exit(1)
		}
		os.Stdout.Write(b)
	case "ack":
		id := strings.ToUpper(flag.Arg(1))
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
		if err1 != nil || err2 != nil {
			logf("email: %v, snmp: %v", err1, err2)
			os.Exit(1)
		}
		fmt.Println("test email and trap sent")
	case "mitigate":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(mitigateCmd(ctx, cfg, flag.Args()[1:]))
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
	if os.Geteuid() != 0 && !c.DryRun {
		logf("must run as root (or use -dry-run)")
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

	now := time.Now()
	st := loadState(c.StateDir)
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

	if err := pm.Refresh(ctx); err != nil {
		add(Item{Kind: "error", Detail: "refreshing package lists failed: " + err.Error()})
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
			add(Item{Kind: "held", Package: u.Name, CVE: cve, Detail: kind + " available but the package is on the exclude list"})
		case c.Action == "notify":
			add(Item{Kind: "available", Package: u.Name, CVE: cve, Detail: kind + " waiting; install with: sudo hekim apply"})
		case c.DryRun:
			add(Item{Kind: "held", Package: u.Name, CVE: cve, Detail: "would be installed (dry run)"})
		default:
			add(Item{Kind: "failed", Package: u.Name, CVE: cve, Detail: kind + " is still not installed after patching"})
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
		add(Item{Kind: "nofix", CVE: id, Package: strings.Join(w.Packages, ","),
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
	var lines []string
	for _, i := range items {
		lines = append(lines, i.String())
	}
	sort.Strings(lines)

	var rep strings.Builder
	fmt.Fprintf(&rep, "Host:    %s (%s, %s)\n", host, osr.Pretty, pmName)
	fmt.Fprintf(&rep, "Checked: %s by hekim %s, action=%s, scope=%s\n", now.Format("2006-01-02 15:04 MST"), version, c.Action, c.PatchMode)
	if len(lines) == 0 {
		rep.WriteString("Status:  OK, nothing needs attention\n")
	} else {
		fmt.Fprintf(&rep, "Status:  %d item(s) need a person\n\n", len(lines))
		for n, l := range lines {
			fmt.Fprintf(&rep, " %d. %s\n", n+1, l)
		}
		if c.Action == "notify" {
			rep.WriteString("\nThis host is set to notify only. To install the waiting updates now: sudo hekim apply\n")
		}
		rep.WriteString("\nFix the items above, then run 'hekim run' to clear this notice.\nDetails: 'hekim status' and the system journal (journalctl -u hekim).\n")
	}
	report := rep.String()
	_ = os.WriteFile(filepath.Join(c.StateDir, "report.txt"), []byte(report), 0o644)
	fmt.Print(report)

	pending := len(lines) > 0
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
			if err := sendEmail(c, subj, report); err != nil {
				logf("email: %v%s", err, pqHint(c, err))
			} else if !c.DryRun {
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
		st.EmailHash = ""
	}

	st.Items, st.Pending, st.LastRun = items, pending, now
	if !c.DryRun {
		if err := st.save(c.StateDir); err != nil {
			logf("state: %v", err)
		}
	}
	if pending {
		return 2
	}
	return 0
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
