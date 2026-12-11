package main

// Mitigations: what Hekim may do about a critical vulnerability that has
// no fix from the distribution yet.
//
// SAFETY MODEL
//   - Off by default (mitigations = off). "notify" only reports which
//     mitigation would apply; "auto" applies it. Nothing here runs unless
//     an administrator turns it on.
//   - Hekim never invents a mitigation and never acts on text from a feed.
//     It only runs rules a person wrote in /etc/hekim/mitigations.d, and it
//     refuses any rule file that is not owned by root or is writable by
//     anyone else.
//   - Some services are never stopped (SSH, databases, routing, DNS,
//     networking, web servers) and port 22 is never firewalled.
//   - Every change is recorded and reversible: config changes are drop-in
//     files Hekim creates, never edits to existing files.
//
// THIS CAN STILL BREAK THINGS. Stopping or limiting a service takes it away
// from its users. You use this at your own risk; see DISCLAIMER.md.

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Rule is one administrator-written mitigation.
type Rule struct {
	File          string
	Name          string
	CVEs          []string
	Packages      []string // globs
	When          string   // exploited (default) | critical
	Action        string   // config | stop | limit | command
	Target        string   // config: drop-in path Hekim creates
	Content       []string // config: lines to write
	Reload        string   // config: command run after writing/removing the file
	Service       string   // stop
	Port          int      // limit; also used for the exposure check
	Proto         string   // limit: tcp | udp
	Allow         []string // limit: CIDRs that stay allowed
	Command       string   // command
	RevertCommand string   // command
	ExposedOnly   bool     // only act if Port is listening on a non-loopback address
}

// Applied records a mitigation Hekim put in place, so it can undo it.
type Applied struct {
	Rule        string    `json:"rule"`
	CVE         string    `json:"cve"`
	Action      string    `json:"action"`
	At          time.Time `json:"at"`
	WasActive   bool      `json:"was_active,omitempty"`   // stop: service was running before
	WasEnabled  bool      `json:"was_enabled,omitempty"`  // stop: service was enabled before
	CreatedFile string    `json:"created_file,omitempty"` // config
}

var protectedServices = regexp.MustCompile(`^(ssh|sshd|openssh.*|systemd.*|dbus.*|network.*|NetworkManager|networking|wpa_supplicant|` +
	`postgres.*|mysql.*|mariadb.*|mongod.*|redis.*|named|bind9|unbound|kresd|pdns.*|bird.*|frr|zebra|bgpd|keepalived|` +
	`haproxy|nginx|apache2|httpd|docker|containerd|kubelet|crio|hekim.*|ferman.*|peyk.*|zamantp|sancak)(\.service)?$`)

const hekimMarker = "# Managed by hekim. Removed automatically when the fix is installed, or with: hekim mitigate revert "

func loadRules(dir string) ([]Rule, []string) {
	var rules []Rule
	var problems []string
	files, _ := filepath.Glob(filepath.Join(dir, "*.conf"))
	sort.Strings(files)
	for _, f := range files {
		if err := checkOwner(f); err != nil {
			problems = append(problems, fmt.Sprintf("%s ignored: %v", f, err))
			continue
		}
		r, err := parseRule(f)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s ignored: %v", f, err))
			continue
		}
		rules = append(rules, r)
	}
	return rules, problems
}

// checkOwner refuses rule files that someone other than root could have
// written, because a rule runs as root.
func checkOwner(path string) error {
	for p := path; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if ok && st.Uid != 0 {
			return fmt.Errorf("%s is not owned by root", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s is writable by group or others", p)
		}
		if p == "/" || p == "." || p == filepath.Dir(p) || p == "/etc" {
			return nil
		}
	}
}

func parseRule(path string) (Rule, error) {
	r := Rule{File: path, When: "exploited", Proto: "tcp", Name: strings.TrimSuffix(filepath.Base(path), ".conf")}
	f, err := os.Open(path)
	if err != nil {
		return r, err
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
			return r, fmt.Errorf("line %d: expected key = value", n)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "description":
		case "cve":
			for _, c := range splitList(strings.ToUpper(v)) {
				r.CVEs = append(r.CVEs, c)
			}
		case "package":
			r.Packages = splitList(v)
		case "when":
			r.When = strings.ToLower(v)
		case "action":
			r.Action = strings.ToLower(v)
		case "file":
			r.Target = v
		case "content":
			r.Content = append(r.Content, v)
		case "reload":
			r.Reload = v
		case "service":
			r.Service = v
		case "port":
			if r.Port, err = strconv.Atoi(v); err != nil || r.Port < 1 || r.Port > 65535 {
				return r, fmt.Errorf("line %d: bad port", n)
			}
		case "proto":
			r.Proto = strings.ToLower(v)
		case "allow":
			r.Allow = splitList(v)
		case "command":
			r.Command = v
		case "revert_command":
			r.RevertCommand = v
		case "only_if_exposed":
			if r.ExposedOnly, err = parseBool(v); err != nil {
				return r, fmt.Errorf("line %d: %v", n, err)
			}
		default:
			return r, fmt.Errorf("line %d: unknown key %q", n, k)
		}
	}
	return r, r.validate()
}

func (r Rule) validate() error {
	if len(r.CVEs) == 0 && len(r.Packages) == 0 {
		return fmt.Errorf("needs cve or package")
	}
	if r.When != "exploited" && r.When != "critical" {
		return fmt.Errorf("when must be exploited or critical")
	}
	if r.ExposedOnly && r.Port == 0 {
		return fmt.Errorf("only_if_exposed needs port")
	}
	switch r.Action {
	case "config":
		if !filepath.IsAbs(r.Target) || len(r.Content) == 0 {
			return fmt.Errorf("config needs an absolute file and at least one content line")
		}
		for _, d := range []string{"/etc/", "/usr/local/etc/"} {
			if strings.HasPrefix(filepath.Clean(r.Target), d) {
				return nil
			}
		}
		return fmt.Errorf("config files must live under /etc or /usr/local/etc")
	case "stop":
		if r.Service == "" {
			return fmt.Errorf("stop needs service")
		}
		if protectedServices.MatchString(r.Service) {
			return fmt.Errorf("Hekim never stops %s; use limit or config instead", r.Service)
		}
	case "limit":
		if r.Port == 0 || (r.Proto != "tcp" && r.Proto != "udp") {
			return fmt.Errorf("limit needs port and proto tcp or udp")
		}
		if r.Port == 22 {
			return fmt.Errorf("Hekim never firewalls port 22, to keep you from being locked out")
		}
		for _, a := range r.Allow {
			if _, _, err := net.ParseCIDR(a); err != nil && net.ParseIP(a) == nil {
				return fmt.Errorf("allow: %q is not an address or CIDR", a)
			}
		}
	case "command":
		if r.Command == "" || r.RevertCommand == "" {
			return fmt.Errorf("command needs both command and revert_command")
		}
	default:
		return fmt.Errorf("action must be config, stop, limit or command")
	}
	return nil
}

// matches says whether this rule covers a watched CVE.
func (r Rule) matches(id string, w *Watch) bool {
	if r.When == "exploited" && !w.KEV {
		return false
	}
	if len(r.CVEs) > 0 && !contains(r.CVEs, id) {
		return false
	}
	if len(r.Packages) > 0 {
		hit := false
		for _, p := range w.Packages {
			if matchAny(r.Packages, p) {
				hit = true
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func (r Rule) describe() string {
	switch r.Action {
	case "config":
		return fmt.Sprintf("write %s (%s)", r.Target, strings.Join(r.Content, "; "))
	case "stop":
		return "stop and disable " + r.Service
	case "limit":
		allow := "nobody"
		if len(r.Allow) > 0 {
			allow = strings.Join(r.Allow, ", ")
		}
		return fmt.Sprintf("allow %s/%d only from loopback and %s", r.Proto, r.Port, allow)
	default:
		return "run: " + r.Command
	}
}

// ---------- exposure check without external tools ----------

// listening reports whether something listens on port on a non-loopback
// address, by reading /proc/net directly.
func listening(proto string, port int) bool {
	files := map[string][]string{"tcp": {"/proc/net/tcp", "/proc/net/tcp6"}, "udp": {"/proc/net/udp", "/proc/net/udp6"}}[proto]
	want := map[string]string{"tcp": "0A", "udp": "07"}[proto]
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if listeningIn(string(b), port, want) {
			return true
		}
	}
	return false
}

func listeningIn(table string, port int, state string) bool {
	for _, l := range strings.Split(table, "\n")[1:] {
		f := strings.Fields(l)
		if len(f) < 4 || f[3] != state {
			continue
		}
		addr, p, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		pn, err := strconv.ParseUint(p, 16, 16)
		if err != nil || int(pn) != port {
			continue
		}
		raw, err := hex.DecodeString(addr)
		if err != nil {
			continue
		}
		// /proc stores each 32-bit word in host (little-endian) order
		for i := 0; i+4 <= len(raw); i += 4 {
			raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
		}
		if !net.IP(raw).IsLoopback() {
			return true
		}
	}
	return false
}

// ---------- applying and reverting ----------

func sh(ctx context.Context, r *Runner, cmd string) error {
	_, err := r.Change(ctx, nil, "sh", "-c", cmd)
	return err
}

func serviceCmd(verb, svc string) string {
	if have("systemctl") {
		switch verb {
		case "stop":
			return "systemctl stop " + svc + " && systemctl mask " + svc
		case "start":
			return "systemctl unmask " + svc + " && systemctl start " + svc
		case "unmask":
			return "systemctl unmask " + svc
		}
	}
	switch verb { // OpenRC and friends
	case "stop":
		return "rc-service " + svc + " stop; rc-update del " + svc + " default"
	case "start":
		return "rc-update add " + svc + " default; rc-service " + svc + " start"
	}
	return "true"
}

func serviceState(ctx context.Context, r *Runner, svc string) (active, enabled bool) {
	if !have("systemctl") {
		return true, true
	}
	_, c1, _ := r.Out(ctx, "systemctl", "is-active", "--quiet", svc)
	_, c2, _ := r.Out(ctx, "systemctl", "is-enabled", "--quiet", svc)
	return c1 == 0, c2 == 0
}

func nftComment(rule string) string { return "hekim:" + rule }

func applyRule(ctx context.Context, r *Runner, rule Rule, cve string) (Applied, error) {
	a := Applied{Rule: rule.Name, CVE: cve, Action: rule.Action, At: time.Now()}
	switch rule.Action {
	case "config":
		if _, err := os.Stat(rule.Target); err == nil {
			if b, _ := os.ReadFile(rule.Target); !strings.HasPrefix(string(b), hekimMarker) {
				return a, fmt.Errorf("%s already exists and was not written by Hekim; refusing to overwrite it", rule.Target)
			}
		}
		body := hekimMarker + rule.Name + "\n# Rule: " + rule.File + "\n" + strings.Join(rule.Content, "\n") + "\n"
		if r.DryRun {
			logf("dry-run: would write %s", rule.Target)
		} else if err := atomicWrite(rule.Target, []byte(body), 0o644); err != nil {
			return a, err
		}
		a.CreatedFile = rule.Target
		if rule.Reload != "" {
			if err := sh(ctx, r, rule.Reload); err != nil {
				_ = os.Remove(rule.Target)
				return a, fmt.Errorf("reload failed, change removed again: %v", err)
			}
		}
	case "stop":
		a.WasActive, a.WasEnabled = serviceState(ctx, r, rule.Service)
		if err := sh(ctx, r, serviceCmd("stop", rule.Service)); err != nil {
			return a, err
		}
	case "limit":
		if !have("nft") {
			return a, fmt.Errorf("limit needs nftables (nft)")
		}
		c := nftComment(rule.Name)
		cmds := []string{
			"nft add table inet hekim",
			"nft 'add chain inet hekim input { type filter hook input priority -10; policy accept; }'",
			fmt.Sprintf("nft add rule inet hekim input iifname lo %s dport %d accept comment '\"%s\"'", rule.Proto, rule.Port, c),
		}
		for _, al := range rule.Allow {
			fam := "ip"
			if strings.Contains(al, ":") {
				fam = "ip6"
			}
			cmds = append(cmds, fmt.Sprintf("nft add rule inet hekim input %s saddr %s %s dport %d accept comment '\"%s\"'", fam, al, rule.Proto, rule.Port, c))
		}
		cmds = append(cmds, fmt.Sprintf("nft add rule inet hekim input %s dport %d drop comment '\"%s\"'", rule.Proto, rule.Port, c))
		for _, cm := range cmds {
			if err := sh(ctx, r, cm); err != nil {
				_ = revertRule(ctx, r, rule, a)
				return a, err
			}
		}
	case "command":
		if err := sh(ctx, r, rule.Command); err != nil {
			return a, err
		}
	}
	return a, nil
}

func revertRule(ctx context.Context, r *Runner, rule Rule, a Applied) error {
	switch a.Action {
	case "config":
		if a.CreatedFile != "" {
			if r.DryRun {
				logf("dry-run: would remove %s", a.CreatedFile)
			} else if err := os.Remove(a.CreatedFile); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		if rule.Reload != "" {
			return sh(ctx, r, rule.Reload)
		}
	case "stop":
		verb := "unmask"
		if a.WasActive {
			verb = "start"
		}
		err := sh(ctx, r, serviceCmd(verb, rule.Service))
		if err == nil && !a.WasEnabled && have("systemctl") {
			_ = sh(ctx, r, "systemctl disable "+rule.Service)
		}
		return err
	case "limit":
		out, _, err := r.Out(ctx, "nft", "-a", "list", "chain", "inet", "hekim", "input")
		if err != nil {
			return err
		}
		c := nftComment(a.Rule)
		for _, l := range strings.Split(out, "\n") {
			if strings.Contains(l, `comment "`+c+`"`) {
				if i := strings.LastIndex(l, "# handle "); i >= 0 {
					h := strings.TrimSpace(l[i+len("# handle "):])
					if err := sh(ctx, r, "nft delete rule inet hekim input handle "+h); err != nil {
						return err
					}
				}
			}
		}
	case "command":
		return sh(ctx, r, rule.RevertCommand)
	}
	return nil
}

func findRule(rules []Rule, name string) (Rule, bool) {
	for _, r := range rules {
		if r.Name == name {
			return r, true
		}
	}
	return Rule{}, false
}

// runMitigations is called once per run with the CVEs that are critical,
// touch an installed package and have no distribution fix.
func runMitigations(ctx context.Context, c Config, st *State, r *Runner, noFix []string, fixed map[string]bool) []Item {
	var items []Item
	if c.Mitigations == "off" {
		if len(st.Applied) > 0 {
			for name, a := range st.Applied {
				items = append(items, Item{Kind: "mitigated", CVE: a.CVE, Detail: fmt.Sprintf("mitigation %q is still in place but mitigations = off, so Hekim won't undo it; run: sudo hekim mitigate revert %s", name, name)})
			}
		}
		return items
	}
	rules, problems := loadRules(c.MitigationsDir)
	for _, p := range problems {
		items = append(items, Item{Kind: "error", Detail: "mitigation rule " + p})
	}

	// Undo mitigations whose CVE the distribution has now fixed.
	for name, a := range st.Applied {
		if !fixed[a.CVE] {
			continue
		}
		rule, ok := findRule(rules, name)
		if !ok {
			items = append(items, Item{Kind: "error", CVE: a.CVE, Detail: fmt.Sprintf("%s is fixed, but rule %q is gone, so Hekim can't undo the mitigation; undo it by hand", a.CVE, name)})
			continue
		}
		if err := revertRule(ctx, r, rule, a); err != nil {
			items = append(items, Item{Kind: "error", CVE: a.CVE, Detail: fmt.Sprintf("%s is fixed, but undoing mitigation %q failed: %v", a.CVE, name, err)})
			continue
		}
		logf("%s fixed by the distribution: mitigation %q undone", a.CVE, name)
		if !r.DryRun {
			delete(st.Applied, name)
		}
	}

	for _, id := range noFix {
		w := st.Watch[id]
		if w == nil {
			continue
		}
		for _, rule := range rules {
			if !rule.matches(id, w) {
				continue
			}
			if a, ok := st.Applied[rule.Name]; ok {
				items = append(items, Item{Kind: "mitigated", CVE: id, Detail: fmt.Sprintf("%q in place since %s (%s). Hekim undoes it when the distribution fixes %s, or run: sudo hekim mitigate revert %s", rule.Name, a.At.Format("2006-01-02 15:04"), rule.describe(), id, rule.Name)})
				continue
			}
			if rule.ExposedOnly && !listening(rule.Proto, rule.Port) {
				logf("%s: rule %q skipped, nothing listens on %s/%d outside loopback", id, rule.Name, rule.Proto, rule.Port)
				continue
			}
			if c.Mitigations == "notify" {
				items = append(items, Item{Kind: "mitigation", CVE: id, Detail: fmt.Sprintf("%q would %s. To apply it: sudo hekim mitigate apply %s", rule.Name, rule.describe(), rule.Name)})
				continue
			}
			logf("CAUTION: applying mitigation %q for %s automatically: %s", rule.Name, id, rule.describe())
			a, err := applyRule(ctx, r, rule, id)
			if err != nil {
				items = append(items, Item{Kind: "error", CVE: id, Detail: fmt.Sprintf("mitigation %q failed: %v", rule.Name, err)})
				continue
			}
			if !r.DryRun {
				st.Applied[rule.Name] = a
			}
			items = append(items, Item{Kind: "mitigated", CVE: id, Detail: fmt.Sprintf("%q applied automatically: %s. Hekim undoes it when the distribution fixes %s, or run: sudo hekim mitigate revert %s", rule.Name, rule.describe(), id, rule.Name)})
		}
	}
	return items
}

const mitigateWarning = `CAUTION: mitigations change how this server behaves. Stopping or limiting a
service takes it away from its users, and a configuration change can have
side effects. Read the rule first. Hekim is provided as is, without any
warranty; you use it at your own risk (see DISCLAIMER.md).
`

// mitigateCmd handles: hekim mitigate list | apply NAME | revert NAME
func mitigateCmd(ctx context.Context, c Config, args []string) int {
	rules, problems := loadRules(c.MitigationsDir)
	for _, p := range problems {
		logf("%s", p)
	}
	st := loadState(c.StateDir)
	if len(args) == 0 || args[0] == "list" {
		fmt.Printf("mitigations = %s, rules in %s\n\n", c.Mitigations, c.MitigationsDir)
		for _, r := range rules {
			state := "ready"
			if a, ok := st.Applied[r.Name]; ok {
				state = "IN PLACE since " + a.At.Format("2006-01-02 15:04") + " for " + a.CVE
			}
			fmt.Printf("  %-24s %s\n  %-24s cve=%s package=%s when=%s [%s]\n\n", r.Name, r.describe(), "", strings.Join(r.CVEs, ","), strings.Join(r.Packages, ","), r.When, state)
		}
		if len(rules) == 0 {
			fmt.Println("  no rules; examples are in packaging/mitigations.d.example in the source")
		}
		return 0
	}
	if len(args) != 2 || (args[0] != "apply" && args[0] != "revert") {
		fmt.Fprintln(os.Stderr, "usage: hekim mitigate list | apply NAME | revert NAME")
		return 2
	}
	if os.Geteuid() != 0 && !c.DryRun {
		logf("must run as root")
		return 1
	}
	lk, err := lock(c.StateDir)
	if err != nil {
		logf("%v", err)
		return 1
	}
	defer lk.Close()
	rule, ok := findRule(rules, args[1])
	if !ok {
		logf("no rule named %q in %s", args[1], c.MitigationsDir)
		return 1
	}
	r := &Runner{Timeout: c.CommandTimeout, DryRun: c.DryRun}
	if args[0] == "apply" {
		if _, done := st.Applied[rule.Name]; done {
			fmt.Println("already in place")
			return 0
		}
		fmt.Fprint(os.Stderr, mitigateWarning)
		cve := "manual"
		if len(rule.CVEs) > 0 {
			cve = rule.CVEs[0]
		}
		a, err := applyRule(ctx, r, rule, cve)
		if err != nil {
			logf("%v", err)
			return 1
		}
		if !c.DryRun {
			st.Applied[rule.Name] = a
			_ = st.save(c.StateDir)
		}
		fmt.Printf("applied: %s\nundo with: sudo hekim mitigate revert %s\n", rule.describe(), rule.Name)
		return 0
	}
	a, ok := st.Applied[rule.Name]
	if !ok {
		a = Applied{Rule: rule.Name, Action: rule.Action, CreatedFile: rule.Target, WasActive: true, WasEnabled: true}
	}
	if err := revertRule(ctx, r, rule, a); err != nil {
		logf("%v", err)
		return 1
	}
	if !c.DryRun {
		delete(st.Applied, rule.Name)
		_ = st.save(c.StateDir)
	}
	fmt.Printf("undone: %s\n", rule.Name)
	return 0
}
