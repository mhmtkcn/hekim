package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Update is one package with a newer version waiting.
type Update struct {
	Name     string
	Security bool
}

// CVEState is what the distro says about one CVE on this host.
type CVEState int

const (
	CVEUnknown CVEState = iota // distro tooling cannot tell us
	CVEFixed                   // fix installed, or host not affected
	CVEPending                 // fix available, not installed
)

// PM is one package manager family.
type PM interface {
	Name() string
	Refresh(ctx context.Context) error
	Installed(ctx context.Context) ([]string, error)
	Pending(ctx context.Context) ([]Update, error)
	ApplySecurity(ctx context.Context, exclude []string) error
	ApplyAll(ctx context.Context, exclude []string) error
	ApplyPackages(ctx context.Context, pkgs []string) error
	RebootRequired(ctx context.Context) bool
	CVE(ctx context.Context, id string) CVEState
	// SecurityMetadata is false where the distro does not label updates
	// as security updates (Alpine, Arch); then every update counts.
	SecurityMetadata() bool
}

// OSRelease is the subset of /etc/os-release we care about.
type OSRelease struct {
	ID, IDLike, Version, Pretty string
}

func parseOSRelease(data []byte) OSRelease {
	var o OSRelease
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = strings.ToLower(v)
		case "ID_LIKE":
			o.IDLike = strings.ToLower(v)
		case "VERSION_ID":
			o.Version = v
		case "PRETTY_NAME":
			o.Pretty = v
		}
	}
	return o
}

func readOSRelease() OSRelease {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := os.ReadFile(p); err == nil {
			return parseOSRelease(b)
		}
	}
	return OSRelease{ID: "linux", Pretty: "Linux"}
}

func have(bin string) bool {
	_, err := exec.LookPath(bin)
	return err == nil
}

// detectPM picks the package manager by what is installed, not by distro
// name, so derivatives we have never heard of still work.
func detectPM(r *Runner) (PM, error) {
	switch {
	case have("apt-get") && have("dpkg-query"):
		return &aptPM{r}, nil
	case have("dnf") || have("dnf5"):
		bin := "dnf"
		if !have("dnf") {
			bin = "dnf5"
		}
		return &rpmPM{r, bin}, nil
	case have("yum"):
		return &rpmPM{r, "yum"}, nil
	case have("zypper"):
		return &zypperPM{r}, nil
	case have("apk"):
		return &apkPM{r}, nil
	case have("pacman"):
		return &pacmanPM{r}, nil
	}
	return nil, errors.New("no supported package manager found (apt, dnf, yum, zypper, apk, pacman)")
}

// Runner executes commands with a timeout and honours dry-run for
// anything that changes the system.
type Runner struct {
	Timeout time.Duration
	DryRun  bool
	Env     []string
}

// Out runs a read-only command and returns stdout. The exit code is
// returned too because several tools use it to carry meaning.
func (r *Runner) Out(ctx context.Context, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, r.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), r.Env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
		err = nil
	}
	if err != nil {
		return "", -1, err
	}
	if code != 0 && out.Len() == 0 {
		out.Write(errb.Bytes())
	}
	return out.String(), code, nil
}

// Change runs a command that modifies the system. okCodes lists exit
// codes that mean success besides 0.
func (r *Runner) Change(ctx context.Context, okCodes []int, name string, args ...string) (int, error) {
	line := name + " " + strings.Join(args, " ")
	if r.DryRun {
		logf("dry-run: would run: %s", line)
		return 0, nil
	}
	logf("running: %s", line)
	out, code, err := r.Out(ctx, name, args...)
	if err != nil {
		return code, err
	}
	if code == 0 {
		return 0, nil
	}
	for _, c := range okCodes {
		if code == c {
			return code, nil
		}
	}
	return code, fmt.Errorf("%s exited %d: %s", name, code, lastLines(out, 8))
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// kernelRebootHint is the distro-neutral test: after a kernel upgrade
// that removed the running kernel, its module directory is gone.
func kernelRebootHint() bool {
	if _, err := os.Stat("/var/run/reboot-required"); err == nil {
		return true
	}
	rel, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return false
	}
	k := strings.TrimSpace(string(rel))
	_, e1 := os.Stat("/lib/modules/" + k)
	_, e2 := os.Stat("/usr/lib/modules/" + k)
	_, e3 := os.Stat("/lib/modules")
	return e1 != nil && e2 != nil && e3 == nil
}

func uniq(s []string) []string {
	m := map[string]bool{}
	var out []string
	for _, v := range s {
		if v != "" && !m[v] {
			m[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// ---------- apt: Debian, Ubuntu, Mint, Raspberry Pi OS, Proxmox ... ----------

type aptPM struct{ r *Runner }

func (p *aptPM) Name() string           { return "apt" }
func (p *aptPM) SecurityMetadata() bool { return true }

var aptOpts = []string{"-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}

func (p *aptPM) Refresh(ctx context.Context) error {
	_, err := p.r.Change(ctx, nil, "apt-get", "-q", "update")
	return err
}

func (p *aptPM) Installed(ctx context.Context) ([]string, error) {
	out, code, err := p.r.Out(ctx, "dpkg-query", "-W", "-f=${Package}\n")
	if err == nil && code != 0 {
		err = fmt.Errorf("dpkg-query exited %d", code)
	}
	return lines(out), err
}

// Simulated upgrade lines look like:
// Inst openssl [3.0.11-1] (3.0.15-1~deb12u1 Debian-Security:12/stable-security [amd64])
var aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[[^\]]*\] )?\((.*)\)`)

func parseAptSim(out string) []Update {
	var u []Update
	for _, l := range lines(out) {
		m := aptInst.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		u = append(u, Update{Name: m[1], Security: strings.Contains(strings.ToLower(m[2]), "security")})
	}
	return u
}

func (p *aptPM) Pending(ctx context.Context) ([]Update, error) {
	out, code, err := p.r.Out(ctx, "apt-get", "-s", "-q", "dist-upgrade")
	if err == nil && code != 0 {
		err = fmt.Errorf("apt-get -s exited %d: %s", code, lastLines(out, 4))
	}
	return parseAptSim(out), err
}

func (p *aptPM) ApplyPackages(ctx context.Context, pkgs []string) error {
	if len(pkgs) == 0 {
		return nil
	}
	args := append([]string{"install", "--only-upgrade"}, aptOpts...)
	_, err := p.r.Change(ctx, nil, "apt-get", append(args, pkgs...)...)
	return err
}

func (p *aptPM) ApplySecurity(ctx context.Context, exclude []string) error {
	u, err := p.Pending(ctx)
	if err != nil {
		return err
	}
	var pk []string
	for _, x := range u {
		if x.Security && !matchAny(exclude, x.Name) {
			pk = append(pk, x.Name)
		}
	}
	return p.ApplyPackages(ctx, uniq(pk))
}

func (p *aptPM) ApplyAll(ctx context.Context, exclude []string) error {
	if len(exclude) == 0 {
		args := append([]string{"upgrade", "--with-new-pkgs"}, aptOpts...)
		_, err := p.r.Change(ctx, nil, "apt-get", args...)
		return err
	}
	u, err := p.Pending(ctx)
	if err != nil {
		return err
	}
	var pk []string
	for _, x := range u {
		if !matchAny(exclude, x.Name) {
			pk = append(pk, x.Name)
		}
	}
	return p.ApplyPackages(ctx, uniq(pk))
}

func (p *aptPM) RebootRequired(ctx context.Context) bool { return kernelRebootHint() }

// Ubuntu Pro client answers CVE questions; plain Debian has no equivalent
// in the base system, so we say "unknown" there.
func (p *aptPM) CVE(ctx context.Context, id string) CVEState {
	if !have("pro") {
		return CVEUnknown
	}
	out, _, err := p.r.Out(ctx, "pro", "fix", id, "--dry-run")
	if err != nil {
		return CVEUnknown
	}
	s := strings.ToLower(out)
	switch {
	case strings.Contains(s, "does not affect"), strings.Contains(s, "is resolved"), strings.Contains(s, "already fixed"):
		return CVEFixed
	case strings.Contains(s, "requires") || strings.Contains(s, "would be fixed") || strings.Contains(s, "apt update && apt install"):
		return CVEPending
	}
	return CVEUnknown
}

// ---------- dnf / yum: RHEL, Alma, Rocky, Oracle, Fedora, CentOS, Amazon ----------

type rpmPM struct {
	r   *Runner
	bin string
}

func (p *rpmPM) Name() string           { return p.bin }
func (p *rpmPM) SecurityMetadata() bool { return true }

func (p *rpmPM) Refresh(ctx context.Context) error {
	_, err := p.r.Change(ctx, nil, p.bin, "-q", "makecache")
	return err
}

func (p *rpmPM) Installed(ctx context.Context) ([]string, error) {
	return rpmInstalled(ctx, p.r)
}

func rpmInstalled(ctx context.Context, r *Runner) ([]string, error) {
	out, code, err := r.Out(ctx, "rpm", "-qa", "--qf", "%{NAME}\n")
	if err == nil && code != 0 {
		err = fmt.Errorf("rpm -qa exited %d", code)
	}
	return lines(out), err
}

// check-update prints "name.arch  version  repo"; exit 100 means updates.
func parseCheckUpdate(out string) []string {
	var names []string
	for _, l := range lines(out) {
		if strings.HasPrefix(l, "Obsoleting") || strings.HasPrefix(l, "Security:") ||
			strings.HasPrefix(l, "Last metadata") || strings.HasPrefix(l, "Loaded plugins") {
			if strings.HasPrefix(l, "Obsoleting") {
				break
			}
			continue
		}
		f := strings.Fields(l)
		if len(f) != 3 {
			continue
		}
		n := f[0]
		if i := strings.LastIndex(n, "."); i > 0 {
			n = n[:i]
		}
		names = append(names, n)
	}
	return uniq(names)
}

func (p *rpmPM) checkUpdate(ctx context.Context, sec bool) ([]string, error) {
	args := []string{"-q", "check-update"}
	if sec {
		args = append(args, "--security")
	}
	out, code, err := p.r.Out(ctx, p.bin, args...)
	if err != nil {
		return nil, err
	}
	if code != 0 && code != 100 {
		return nil, fmt.Errorf("%s check-update exited %d: %s", p.bin, code, lastLines(out, 4))
	}
	return parseCheckUpdate(out), nil
}

func (p *rpmPM) Pending(ctx context.Context) ([]Update, error) {
	all, err := p.checkUpdate(ctx, false)
	if err != nil {
		return nil, err
	}
	sec, err := p.checkUpdate(ctx, true)
	if err != nil {
		return nil, err
	}
	s := map[string]bool{}
	for _, n := range sec {
		s[n] = true
	}
	var u []Update
	for _, n := range all {
		u = append(u, Update{Name: n, Security: s[n]})
	}
	return u, nil
}

func excludeArgs(ex []string) []string {
	var a []string
	for _, e := range ex {
		a = append(a, "--exclude="+e)
	}
	return a
}

func (p *rpmPM) ApplySecurity(ctx context.Context, exclude []string) error {
	args := append([]string{"-y", "upgrade", "--security"}, excludeArgs(exclude)...)
	_, err := p.r.Change(ctx, nil, p.bin, args...)
	return err
}

func (p *rpmPM) ApplyAll(ctx context.Context, exclude []string) error {
	args := append([]string{"-y", "upgrade"}, excludeArgs(exclude)...)
	_, err := p.r.Change(ctx, nil, p.bin, args...)
	return err
}

func (p *rpmPM) ApplyPackages(ctx context.Context, pkgs []string) error {
	if len(pkgs) == 0 {
		return nil
	}
	_, err := p.r.Change(ctx, nil, p.bin, append([]string{"-y", "upgrade"}, pkgs...)...)
	return err
}

func (p *rpmPM) RebootRequired(ctx context.Context) bool {
	if _, code, err := p.r.Out(ctx, p.bin, "needs-restarting", "-r"); err == nil && code == 1 {
		return true
	}
	if have("needs-restarting") {
		if _, code, err := p.r.Out(ctx, "needs-restarting", "-r"); err == nil && code == 1 {
			return true
		}
	}
	return kernelRebootHint()
}

func (p *rpmPM) CVE(ctx context.Context, id string) CVEState {
	out, code, err := p.r.Out(ctx, p.bin, "-q", "updateinfo", "list", "--cve="+id)
	if err != nil || code != 0 {
		return CVEUnknown
	}
	if strings.Contains(out, id) || len(lines(out)) > 0 {
		return CVEPending
	}
	out, code, err = p.r.Out(ctx, p.bin, "-q", "updateinfo", "list", "--installed", "--cve="+id)
	if err == nil && code == 0 && len(lines(out)) > 0 {
		return CVEFixed
	}
	return CVEUnknown
}

// ---------- zypper: SLES, openSUSE ----------

type zypperPM struct{ r *Runner }

func (p *zypperPM) Name() string           { return "zypper" }
func (p *zypperPM) SecurityMetadata() bool { return true }

// zypper: 100 updates needed, 102 reboot needed, 103 zypper restarted itself.
var zypperOK = []int{100, 101, 102, 103}

func (p *zypperPM) Refresh(ctx context.Context) error {
	_, err := p.r.Change(ctx, nil, "zypper", "-n", "--quiet", "refresh")
	return err
}

func (p *zypperPM) Installed(ctx context.Context) ([]string, error) { return rpmInstalled(ctx, p.r) }

type zyUpdate struct {
	Name     string `xml:"name,attr"`
	Kind     string `xml:"kind,attr"`
	Category string `xml:"category,attr"`
	Status   string `xml:"status,attr"`
}

type zyStream struct {
	Updates []zyUpdate `xml:"update-status>update-list>update"`
}

func parseZypperXML(out string) []zyUpdate {
	var s zyStream
	if err := xml.Unmarshal([]byte(out), &s); err != nil {
		return nil
	}
	return s.Updates
}

func (p *zypperPM) Pending(ctx context.Context) ([]Update, error) {
	out, code, err := p.r.Out(ctx, "zypper", "-n", "--xmlout", "list-updates")
	if err != nil {
		return nil, err
	}
	if code != 0 && code != 100 {
		return nil, fmt.Errorf("zypper list-updates exited %d", code)
	}
	var u []Update
	for _, x := range parseZypperXML(out) {
		u = append(u, Update{Name: x.Name})
	}
	// Security patches are a separate object type in zypper.
	out, _, err = p.r.Out(ctx, "zypper", "-n", "--xmlout", "list-patches", "--category", "security")
	if err == nil {
		for _, x := range parseZypperXML(out) {
			u = append(u, Update{Name: "patch:" + x.Name, Security: true})
		}
	}
	return u, nil
}

func (p *zypperPM) ApplySecurity(ctx context.Context, exclude []string) error {
	if len(exclude) > 0 {
		logf("zypper: exclude is not applied to patches; use 'zypper addlock' for packages that must not change")
	}
	args := []string{"-n", "patch", "--category", "security", "--auto-agree-with-licenses"}
	code, err := p.r.Change(ctx, zypperOK, "zypper", args...)
	if err == nil && code == 103 { // zypper updated itself; run again
		_, err = p.r.Change(ctx, zypperOK, "zypper", args...)
	}
	return err
}

func (p *zypperPM) ApplyAll(ctx context.Context, exclude []string) error {
	if err := p.ApplySecurity(ctx, exclude); err != nil {
		return err
	}
	_, err := p.r.Change(ctx, zypperOK, "zypper", "-n", "update", "--auto-agree-with-licenses")
	return err
}

func (p *zypperPM) ApplyPackages(ctx context.Context, pkgs []string) error {
	if len(pkgs) == 0 {
		return nil
	}
	_, err := p.r.Change(ctx, zypperOK, "zypper", append([]string{"-n", "update", "--auto-agree-with-licenses"}, pkgs...)...)
	return err
}

func (p *zypperPM) RebootRequired(ctx context.Context) bool {
	if _, code, err := p.r.Out(ctx, "zypper", "needs-rebooting"); err == nil && code == 102 {
		return true
	}
	return kernelRebootHint()
}

func (p *zypperPM) CVE(ctx context.Context, id string) CVEState {
	out, _, err := p.r.Out(ctx, "zypper", "-n", "--xmlout", "list-patches", "--all", "--cve="+id)
	if err != nil {
		return CVEUnknown
	}
	st := CVEUnknown
	for _, x := range parseZypperXML(out) {
		switch x.Status {
		case "needed":
			return CVEPending
		case "applied", "not-needed":
			st = CVEFixed
		}
	}
	return st
}

// ---------- apk: Alpine ----------

type apkPM struct{ r *Runner }

func (p *apkPM) Name() string { return "apk" }

// Alpine stable branches only receive fixes, so every update is treated
// as a security update.
func (p *apkPM) SecurityMetadata() bool { return false }

func (p *apkPM) Refresh(ctx context.Context) error {
	_, err := p.r.Change(ctx, nil, "apk", "-q", "update")
	return err
}

func (p *apkPM) Installed(ctx context.Context) ([]string, error) {
	out, _, err := p.r.Out(ctx, "apk", "info", "-q")
	return lines(out), err
}

var apkVer = regexp.MustCompile(`^(.+)-([0-9][^-]*-r[0-9]+)$`)

func parseApkVersion(out string) []Update {
	var u []Update
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 2 || f[1] != "<" {
			continue
		}
		if m := apkVer.FindStringSubmatch(f[0]); m != nil {
			u = append(u, Update{Name: m[1], Security: true})
		}
	}
	return u
}

func (p *apkPM) Pending(ctx context.Context) ([]Update, error) {
	out, _, err := p.r.Out(ctx, "apk", "version", "-l", "<")
	return parseApkVersion(out), err
}

func (p *apkPM) ApplySecurity(ctx context.Context, exclude []string) error {
	return p.ApplyAll(ctx, exclude)
}

func (p *apkPM) ApplyAll(ctx context.Context, exclude []string) error {
	if len(exclude) == 0 {
		_, err := p.r.Change(ctx, nil, "apk", "upgrade", "--no-interactive")
		return err
	}
	u, err := p.Pending(ctx)
	if err != nil {
		return err
	}
	var pk []string
	for _, x := range u {
		if !matchAny(exclude, x.Name) {
			pk = append(pk, x.Name)
		}
	}
	return p.ApplyPackages(ctx, uniq(pk))
}

func (p *apkPM) ApplyPackages(ctx context.Context, pkgs []string) error {
	if len(pkgs) == 0 {
		return nil
	}
	_, err := p.r.Change(ctx, nil, "apk", append([]string{"add", "--upgrade", "--no-interactive"}, pkgs...)...)
	return err
}

func (p *apkPM) RebootRequired(ctx context.Context) bool     { return kernelRebootHint() }
func (p *apkPM) CVE(ctx context.Context, id string) CVEState { return CVEUnknown }

// ---------- pacman: Arch and friends ----------

type pacmanPM struct{ r *Runner }

func (p *pacmanPM) Name() string { return "pacman" }

// Arch is rolling and does not support partial upgrades, so "security"
// means a full -Syu there.
func (p *pacmanPM) SecurityMetadata() bool { return false }

func (p *pacmanPM) Refresh(ctx context.Context) error { return nil } // -Syu refreshes

func (p *pacmanPM) Installed(ctx context.Context) ([]string, error) {
	out, _, err := p.r.Out(ctx, "pacman", "-Qq")
	return lines(out), err
}

func (p *pacmanPM) Pending(ctx context.Context) ([]Update, error) {
	if !have("checkupdates") { // pacman-contrib; safe, uses a temp db
		return nil, nil
	}
	out, _, err := p.r.Out(ctx, "checkupdates")
	var u []Update
	for _, l := range lines(out) {
		u = append(u, Update{Name: strings.Fields(l)[0], Security: true})
	}
	return u, err
}

func (p *pacmanPM) ApplySecurity(ctx context.Context, exclude []string) error {
	return p.ApplyAll(ctx, exclude)
}

func (p *pacmanPM) ApplyAll(ctx context.Context, exclude []string) error {
	args := []string{"-Syu", "--noconfirm"}
	for _, e := range exclude {
		args = append(args, "--ignore", e)
	}
	_, err := p.r.Change(ctx, nil, "pacman", args...)
	return err
}

// Partial upgrades break Arch; a targeted fix becomes a full upgrade.
func (p *pacmanPM) ApplyPackages(ctx context.Context, pkgs []string) error {
	if len(pkgs) == 0 {
		return nil
	}
	return p.ApplyAll(ctx, nil)
}

func (p *pacmanPM) RebootRequired(ctx context.Context) bool     { return kernelRebootHint() }
func (p *pacmanPM) CVE(ctx context.Context, id string) CVEState { return CVEUnknown }

func matchAny(patterns []string, name string) bool {
	c := Config{Exclude: patterns}
	return c.excluded(name)
}
