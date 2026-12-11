# Hekim

Hekim keeps Linux servers patched against critical vulnerabilities. Twice a
day it reads the critical CVE feeds, installs the security updates your
distribution has published, and when it can't fix something on its own it
tells you three ways: a notice when you log in, an email, and an SNMP trap
to your monitoring system.

It's one static binary with no dependencies outside the Go standard
library, and it runs on any distribution that uses apt, dnf, yum, zypper,
apk or pacman.

*Hekim* is Turkish for physician. The Ottoman palace kept a *hekimbaşı*,
a chief physician, who looked after the health of the household every day
rather than waiting for someone to fall ill. Hekim is a sibling of
[Ferman DNS](https://github.com/mhmtkcn/ferman-dns),
[Peyk DNS](https://github.com/mhmtkcn/peyk-dns),
[Zamantp](https://github.com/mhmtkcn/zamantp) and
[Sancak](https://github.com/mhmtkcn/sancak).

## Why another tool

Most of the pieces already exist, and they're good:

| Tool | What it does | What it leaves out |
|---|---|---|
| unattended-upgrades, dnf-automatic, zypper timers | Install updates on one host | Each distro needs its own; they don't read CVE feeds, write a login notice or send traps |
| [Vuls](https://github.com/future-architect/vuls), OpenSCAP | Find vulnerabilities | Report only; they don't patch |
| Foreman/Katello, Uyuni, Landscape | Fleet patching with a central server | You run and maintain a server and database |

What I couldn't find was one small program that does the whole loop on each
host: watch critical CVE feeds, patch, and raise its hand through the
channels a NOC already watches when it needs a person. That's Hekim. If you
already run Foreman or Uyuni, keep it. Hekim is for fleets that don't want
another server to look after.

## What a run does

1. **Reads the feeds.** It reads [cve.now](https://cve.now), which merges
   the CVE List, NVD, GitHub advisories, OSV, CISA KEV and EPSS, and also the
   [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
   catalogue directly, as a second source. It keeps entries marked critical,
   known to be exploited, or at or above `min_cvss`, then matches their
   products against the packages installed on this host.
2. **Patches.** It refreshes package lists and installs the updates the
   distribution marks as security fixes, plus any update for a package that
   a critical CVE matched. The distribution's own advisories (DSA, USN,
   RHSA, SUSE-SU and so on) decide what gets installed: Hekim never pulls
   packages from anywhere else.
3. **Checks its work.** It lists updates again. Anything still pending,
   anything held back by your `exclude` list, any critical CVE on an
   installed package with no distribution fix yet, and any pending reboot
   becomes an open item.
4. **Tells you.** If there are open items, it writes the login notice, sends
   an email, and sends a `hekimPatchPending` SNMP trap. When everything is
   resolved, it removes the notice and sends one "all clear" email and one
   `hekimPatchCleared` trap.

A run exits with `0` when nothing needs attention, `2` when a person is
needed, and `1` when it couldn't run at all.

## Install

```sh
git clone https://github.com/mhmtkcn/hekim && cd hekim
make            # needs Go 1.24 or later; builds a static binary
sudo make install
sudo hekim -dry-run run      # see what it would do, change nothing
```

`make install` copies the binary to `/usr/local/sbin`, puts a commented
configuration in `/etc/hekim/hekim.conf`, and runs Hekim at 06:00 and 18:00
with up to 45 minutes of random delay, so a fleet doesn't all restart
services in the same minute. It uses a systemd timer where systemd is
running, and `/etc/cron.d/hekim` otherwise.

`make dist` cross-builds static binaries for amd64, arm64, 386, arm,
riscv64, ppc64le and s390x. The same binary runs on glibc and musl
distributions.

## Supported systems

| Package manager | Distributions | Security updates come from | "Is this CVE fixed here?" |
|---|---|---|---|
| apt | Debian, Ubuntu, Mint, Raspberry Pi OS, Proxmox, Devuan | the `-security` archive | Ubuntu, through `pro fix --dry-run`; unknown on Debian |
| dnf / dnf5 / yum | RHEL, AlmaLinux, Rocky, Oracle, CentOS, Fedora, Amazon Linux | updateinfo (`--security`) | yes, through `updateinfo --cve` |
| zypper | SLES, openSUSE Leap and Tumbleweed | security patches | yes, through `list-patches --cve` |
| apk | Alpine | every update (stable branches only ship fixes) | unknown |
| pacman | Arch, Manjaro, EndeavourOS | full `-Syu` (Arch doesn't support partial upgrades) | unknown |

Hekim picks the package manager by what's installed, not by distribution
name, so derivatives work without changes. Gentoo, NixOS, Void, Slackware
and Clear Linux aren't supported yet.

Where the distribution can't say whether a CVE is fixed, a critical CVE that
matches an installed package and has no pending update shows up as
**CHECK CVE**. Look at it, and once you're satisfied the installed version
is fixed or mitigated, run `hekim ack CVE-…` to stop the reminder. Reminders
also expire after `watch_days`.

## The login notice

Where `pam_motd` reads `/etc/motd.d`, Hekim owns one file there
(`/etc/motd.d/90-hekim`). Everywhere else it keeps a fenced block inside
`/etc/motd` and never touches the rest of the file. It looks like this:

```
======== HEKIM: this host needs manual patching ========
Host:    edge-gru-01 (Debian GNU/Linux 12 (bookworm), apt)
Checked: 2026-12-10 18:21 UTC by hekim 1.0.0, patch_mode=security
Status:  2 item(s) need a person

 1. HELD BACK [postgresql-16]: security update available but the package is on the exclude list
 2. REBOOT: updates are installed but only take effect after a reboot (kernel or core libraries)

Fix the items above, then run 'hekim run' to clear this notice.
Details: 'hekim status' and the system journal (journalctl -u hekim).
======== end of hekim notice ========
```

## Email

Set `email_to`. Hekim uses SMTP when `smtp_host` is set. It requires
STARTTLS unless you turn that off, and port 465 uses implicit TLS.
Otherwise it uses the local `/usr/sbin/sendmail`. It emails when the list of
open items changes, repeats at most once per `email_repeat` (24 hours by
default), and sends one "all clear" when everything is resolved, so running
twice a day doesn't flood the inbox.

## SNMP traps

Set `snmp_targets` and put the community string in a file named by
`snmp_community_file`. Hekim sends SNMPv2c traps:

| OID (under `snmp_base_oid`) | Name | Type |
|---|---|---|
| `.0.1` | hekimPatchPending | notification, sent every run while items are open |
| `.0.2` | hekimPatchCleared | notification, sent once when resolved |
| `.1.1` | hekimHost | string |
| `.1.2` | hekimOutstanding | integer |
| `.1.3` | hekimRebootRequired | 1 = yes, 2 = no |
| `.1.4` | hekimSummary | string, up to 255 bytes |

Load [`mib/HEKIM-MIB.txt`](mib/HEKIM-MIB.txt) into LibreNMS, Zabbix,
OpenNMS, PRTG or snmptrapd to get readable names. The default base OID is
under net-snmp's experimental arc. If your organisation has a private
enterprise number, move it there with `snmp_base_oid` and edit the MIB to
match.

`hekim test-notify` sends a test email and trap.

## Safety defaults

Automatic patching of production servers is a trade-off. An update can
restart a service or change behaviour. Hekim's defaults lean careful:

- **Security updates only** (`patch_mode = security`). Feature updates wait
  for you.
- **No automatic reboots.** A needed reboot is reported. If you want
  reboots, set `auto_reboot = yes` and a `reboot_window`.
- **`exclude`** keeps databases, kernels or anything else you want to
  patch by hand away from Hekim. Held-back security updates are still
  reported, so they aren't forgotten.
- **Your configuration files win.** On apt hosts, a changed config file is
  kept (`--force-confold`).
- **`-dry-run`** shows every command it would run and changes nothing.
- **One run at a time.** A lock stops overlapping runs, and every command
  has a timeout.
- **Unknown settings are rejected**, so a typo can't quietly switch a safety
  setting off.

For a fleet, roll it out in rings: a few hosts with `patch_mode = none` to
see the reports, then canaries with `security`, then everyone.

## Post-quantum status

**Partly post-quantum.** Connections to the vulnerability feeds and to your
SMTP server use Go's TLS stack, which offers the hybrid X25519 + ML-KEM-768
key exchange by default. Those sessions are post-quantum whenever the server
supports it.

Not post-quantum yet:

- **SNMPv2c traps** aren't encrypted or authenticated at all. Send them only
  over a management network or VPN. SNMPv3 (USM) support is planned.
- **Package signatures** are checked by your distribution's package manager
  with its own keys (RSA, Ed25519 or ECDSA). That's outside Hekim, and
  distributions haven't moved to post-quantum signatures yet.
- **TLS certificates** are signed with classical algorithms until public
  CAs issue post-quantum ones.
- **Release binaries** aren't signed yet. Build from source, or check the
  `SHA256SUMS` that `make dist` produces.

## What it does not do

- Roll back an update. Use filesystem snapshots (Btrfs/snapper, LVM, ZFS)
  if you need that.
- Patch software installed outside the package manager (containers, language
  packages, tarballs). cve.now entries for npm, PyPI and similar registries
  are ignored, because those names don't map to OS packages.
- Run as a central server. Each host looks after itself and reports to the
  systems you already have.
- Live-patch kernels. If you use Canonical Livepatch, kpatch or KernelCare,
  they work alongside Hekim.

## Commands

```
hekim run           check feeds, patch, notify
hekim status        show the last report
hekim ack CVE-ID    stop reminding about a CVE you checked by hand
hekim test-notify   send a test email and SNMP trap
hekim check-config  validate /etc/hekim/hekim.conf
hekim version
```

Options: `-c FILE` for another configuration file, `-dry-run` to change
nothing.

## Credits

Vulnerability data comes from [cve.now](https://cve.now). Its summaries are
CC-BY 4.0, and its source data belongs to each provider. Known-exploited data
also comes from the CISA KEV catalogue. Neither project endorses Hekim.

## License

BSD 3-Clause. See [LICENSE](LICENSE).

Made by [Mehmet Akcin](https://mehmet.akcin.net).
