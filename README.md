# Hekim

> **Read [DISCLAIMER.md](DISCLAIMER.md) before you let Hekim change anything.**
> Out of the box it changes nothing: it reads the feeds and tells you what
> it finds. Automatic patching, automatic reboots and mitigations are off
> until you turn them on. Use Hekim at your own risk. It is provided as is,
> without warranty of any kind.
> We recommend testing patching, reboots and recovery on a disposable copy
> of the target host before enabling automation in production.

Hekim keeps Linux servers patched against critical vulnerabilities. Twice a
day it reads the critical CVE feeds, installs the security updates your
distribution has published, and when it can't fix something on its own it
tells you three ways: a notice when you log in, an email, and an SNMP trap
to your monitoring system.

![hekim scan, hekim pq and hekim report in a terminal](docs/demo.svg)

You choose, per host, whether Hekim patches on its own or only tells
people what's waiting so a person installs it with one command. Every
connection it makes is post-quantum by default.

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
2. **Patches, or only reports.** With `action = notify` it installs
   nothing and goes straight to step 4, listing every waiting update and
   the CVEs it fixes. Otherwise it refreshes package lists and installs the updates the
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

## Try it in ten seconds, changing nothing

```sh
hekim scan
```

No root, no configuration, no install beyond the binary. It answers one
question: which critical or actively exploited vulnerabilities touch the
software on this server right now, and which security updates are
waiting. It changes nothing and writes nothing. Add `--json` for scripts,
or `--days 30` to look further back (needs a cve.now key beyond 3 days).

```
Host:    web-01 (Debian GNU/Linux 12 (bookworm), apt)
Checked: 2026-12-10 21:39 UTC by hekim 1.4.0, read-only scan
Grade:   D · 55/100, 1 exploited still open
Status:  2 item(s) need a person

 1. UPDATE READY CVE-2024-6387 [openssh-server]: security update waiting ...
 2. CHECK CVE CVE-2026-xxxx [sudo]: ... Exploited in the wild. ...
```

Container images work the same way (experimental, needs docker or
podman): `hekim scan image nginx:latest`. Hekim runs its own static binary
inside a throwaway container so the image's package manager answers.

## Install

**Packages.** Every [release](https://github.com/mhmtkcn/hekim/releases/latest)
has .deb, .rpm, .apk and Arch packages for amd64 and arm64, static
binaries for amd64, arm64, 386, armv7, riscv64, ppc64le and s390x, a
`SHA512SUMS` file, a Sigstore signature bundle for every file, and GitHub
build provenance. Packages install in notify-only mode and enable the
twice-daily timer.

```sh
# check a download before installing it
sha512sum -c --ignore-missing SHA512SUMS
cosign verify-blob --bundle hekim_1.4.0_amd64.deb.sigstore.json \
  --certificate-identity-regexp '^https://github.com/mhmtkcn/hekim/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com hekim_1.4.0_amd64.deb
gh attestation verify hekim_1.4.0_amd64.deb --repo mhmtkcn/hekim
```

Fleet installs: an [Ansible role](contrib/ansible) and a
[cloud-init snippet](contrib/cloud-init/hekim.yaml), both checking
`SHA512SUMS` before installing.

**From source:**

```sh
git clone https://github.com/mhmtkcn/hekim && cd hekim
make            # needs Go 1.27.5 or later; builds a static binary
sudo make install            # asks: patch automatically, or notify only?
sudo hekim -dry-run run      # see what it would do, change nothing
```

To skip the question, run `sudo sh packaging/install.sh --patch ./hekim`
or `--notify`, which is handy for configuration management.

## Patch automatically, or just tell me

Set `action` in `/etc/hekim/hekim.conf`:

| `action` | What happens twice a day |
|---|---|
| `notify` (default) | Installs nothing. The login notice, email and SNMP trap list every waiting update, with the CVEs it fixes |
| `patch` (opt-in, at your own risk) | Installs the updates, then reports only what it couldn't fix |

On a notify host, a person installs everything that's waiting with:

```sh
sudo hekim apply
```

`apply` uses the same `patch_mode` and `exclude` settings, then clears the
notice if everything went in. A common setup is `patch` on stateless web
and cache servers and `notify` on databases, routers and anything you
want a person to watch while it restarts.

The installer asks which one you want, defaults to notify, and makes you
type `yes` before it turns on automatic patching.

`patch_mode` decides which updates count: `security` (the default) or
`all`. Version 1.0's `patch_mode = none` still works and means
`action = notify`.

## Report cards, badges and fleet reports

Every run writes `report.json` in the state directory.

```sh
hekim report --html card.html --badge badge.svg     # this host
hekim report --html fleet.html web-*.json db-*.json # many hosts, worst first
```

The badge reads like `hekim | 0 exploited open · A`. The fleet report is
one page meant for the person who asks "are we patched?": a grade per
host, exploited bugs still open, and every open item. Hekim also measures
**time to fix**: how many hours each critical CVE stayed open on the host,
from the run that first saw it to the run that found it fixed.

## Slack, Teams, Discord, PagerDuty and Prometheus

- **Webhooks:** put one URL per line in a root-only file and point
  `webhook_file` at it. Slack, Teams (Workflows), Discord and generic JSON
  are detected from the URL; PagerDuty is `pagerduty:<routing key>` and
  resolves itself when the host is clean again. Webhook URLs are secrets,
  so they never go in `hekim.conf` and never appear in logs.
- **Prometheus:** if node_exporter's textfile collector directory exists,
  Hekim writes `hekim.prom` there on every run: open items by kind,
  exploited bugs still open, reboot needed, score, mitigations in place
  and median time to fix. A Grafana dashboard is in
  [`contrib/grafana`](contrib/grafana).

## Post-quantum check for your own services

```sh
hekim pq
```

Checks every service listening on the server and says whether it offers
post-quantum key exchange: TLS (HTTPS, IMAPS, SMTP with STARTTLS) for
hybrid ML-KEM, SSH for mlkem768x25519 or sntrup761x25519. Read-only, no
root. For a public domain, [PQ Ready](https://pq.akcin.net) does the same
from the outside.

```
 PQ   127.0.0.1:22     ssh    SSH-2.0-OpenSSH_9.6 offers sntrup761x25519-sha512@openssh.com
 !!   127.0.0.1:443    tls    TLS works, but only with classical key exchange; enable X25519MLKEM768 ...
```

## For AI assistants: a read-only MCP server

`hekim mcp` speaks the Model Context Protocol on stdin/stdout, so AI
assistants or your own agents can ask "what's exposed on this
server?" Four tools, all read-only: last report, fresh scan, post-quantum
check, mitigation rules. Agents can't patch or apply mitigations through
it; a person does that.

```json
{ "mcpServers": { "hekim": { "command": "ssh", "args": ["web-01", "hekim", "mcp"] } } }
```

## Exploited on Linux this week

`hekim weekly --html week.html` builds a page of critical and exploited
CVEs from the last seven days in software Linux distributions ship. The
repository publishes it every Monday on its GitHub Pages site.

## When the fix exists upstream but not in your distribution yet

Hekim never downloads or builds code from outside your package manager.
It runs as root on every server, so pulling fixes from wherever they're
published would turn a compromised download page or feed into root on
your whole fleet. It would also fight your distribution, which often
backports a fix without changing the version number.

What it does instead, for a critical CVE with no distribution fix:

- shows the vendor's advisory or upstream patch link from cve.now, and
  CISA's "required action" for exploited bugs, in the notice and email;
- installs from the vendor's own repository automatically if **you** have
  added it (nginx.org, PGDG for PostgreSQL, Docker and many others run
  signed repositories), because then it's just another package source;
- leaves kernels to live-patching tools such as Canonical Livepatch, kpatch
  or KernelCare, which work alongside it.

## Mitigations (off by default)

For the gap between "exploited in the wild" and "your distribution has a
fix", Hekim can apply a mitigation, but only one that a root user wrote
and placed in `/etc/hekim/mitigations.d`. It never acts on text from a
feed, and it ignores rule files that aren't owned by root or that others
can write to.

```
mitigations = off      # default: rules are ignored
mitigations = notify   # report the rule that would apply; a person runs it
mitigations = auto     # apply it automatically (at your own risk)
```

A rule only fires when every condition holds: the CVE is critical and, by
default, known to be exploited; it touches a package installed on this
server; the distribution has no fix yet; and, if the rule asks for it, the
service is listening on a non-loopback address. Four actions are possible:

| `action` | What it does | Undo |
|---|---|---|
| `config` | Writes a drop-in file Hekim creates (never edits your files) and runs a reload command; if the reload fails, the file is removed again | Removes the file and reloads |
| `limit` | nftables rules in their own `inet hekim` table: the port stays open to loopback and the networks you list, closed to everyone else | Deletes exactly those rules |
| `stop` | Stops and masks a service | Unmasks it, and starts it again if it was running |
| `command` | Runs a command you wrote, with a revert command you also wrote | Runs the revert command |

Built-in limits that no rule can override: Hekim never stops SSH,
databases, DNS, routing, networking, container runtimes or web servers, and
never firewalls port 22. It never overwrites a file it didn't create. Every
mitigation is recorded, shown in every notice while it's active, and undone
automatically when the distribution reports the CVE fixed. Where the
distribution can't say (Debian, Alpine, Arch), it stays in place and keeps
reminding you until a person runs `sudo hekim mitigate revert NAME`.

```
sudo hekim mitigate list           # rules, and which are in place
sudo hekim mitigate apply NAME     # a person applies one now
sudo hekim mitigate revert NAME    # and undoes it
```

Example rules (OpenSSH regreSSHion workaround, stopping cups-browsed, and
a port-limit template) are in
[`packaging/mitigations.d.example`](packaging/mitigations.d.example). They
are examples, not advice for your servers. Read and test them before you
copy any.

Hekim only watches CVEs that cve.now or CISA mark critical or exploited,
or that score at or above `min_cvss`. A rule for anything less never
fires on its own.

## cve.now API key

Hekim works without a key. With a free key from
[cve.now/settings](https://cve.now/settings) it looks back 90 days instead
of 3 (useful after a host has been off for a while) and gets higher rate
limits. Put the key on each server:

```sh
sudo install -m 600 /dev/null /etc/hekim/cvenow.key
sudo sh -c 'cat > /etc/hekim/cvenow.key'   # paste the key, then Ctrl-D
```

Hekim reads it from there automatically. Keep it out of Git and out of
images you share; distribute it with your secrets tooling.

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

Where the distribution can't say whether a CVE is fixed (Debian, Alpine,
Arch), only CVEs that are **exploited in the wild** and match an installed
package with no pending update show up as **CHECK CVE**; otherwise every
critical kernel CVE would land on every host. RHEL, SUSE and Ubuntu (with
the Pro client) answer per CVE, so there Hekim reports critical ones too. Look at it, and once you're satisfied the installed version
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

Hekim sends SNMPv3 traps, authenticated with HMAC-SHA-512
(usmHMAC384SHA512AuthProtocol, RFC 7860) and encrypted with AES-256.
Set `snmp_targets`, and put the two passwords in the files named by
`snmp_auth_password_file` and `snmp_priv_password_file`. Then run:

```
$ hekim snmp-info
Engine ID:      0x80001f880468656b696d3a7765622d3031
...
For net-snmp's snmptrapd.conf (5.9 or later):
  createUser -e 0x80001f880468656b696d3a7765622d3031 hekim SHA-512 <auth password> AES-256 <priv password>
  authUser log,execute hekim priv
```

The engine ID comes from the host name, so it stays the same across runs.
Tested against net-snmp 5.9 snmptrapd and pysnmp 7. Both decode the traps,
and both drop traps sent with the wrong keys. With SHA-512 the key is
long enough that the "Blumenthal" and "Reeder" AES-256 variants some
managers ask you to pick between come out identical, so either works.

SNMPv2c is still there for old managers (`snmp_version = 2c`), but it
sends everything unencrypted, so it needs `require_pq = no`.

The traps carry:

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

## Standards and interoperability

Hekim is a host patch-management and reporting tool, not an IETF
protocol implementation for vulnerability assessment. Its communication
interfaces rely on the following specifications.

| Area | IETF references | Hekim scope |
|---|---|---|
| Secure transport | [RFC 8446](https://www.rfc-editor.org/info/rfc8446) | TLS 1.3 for supported outbound HTTPS and SMTP connections |
| Email notifications | [RFC 5321](https://www.rfc-editor.org/info/rfc5321), [RFC 3207](https://www.rfc-editor.org/info/rfc3207), [RFC 8314](https://www.rfc-editor.org/info/rfc8314) | SMTP, STARTTLS and implicit TLS when configured; local mail delivery is delegated |
| SNMP notifications | [RFC 3416](https://www.rfc-editor.org/info/rfc3416), [RFC 3414](https://www.rfc-editor.org/info/rfc3414), [RFC 7860](https://www.rfc-editor.org/info/rfc7860) | SNMPv3 traps with USM and HMAC-SHA-512 authentication |
| SNMP privacy | [RFC 3826](https://www.rfc-editor.org/info/rfc3826) | AES privacy context; Hekim uses an AES-256 interoperability extension, not the AES-128 protocol specified by RFC 3826 |

The Hekim score and CVE matching rules are application policies, not
IETF-defined compliance or risk ratings. Package verification and
installation are delegated to the operating system's package manager.
The table is an interoperability reference, not an exhaustive
conformance or cryptographic assurance claim.

## Safety defaults

Everything that could hurt is off until you turn it on:

| Setting | Default | What turning it on risks |
|---|---|---|
| `action` | `notify` | `patch` installs updates that can restart services or change behaviour |
| `auto_reboot` | `no` | Reboots interrupt everything on the server |
| `mitigations` | `off` | `auto` can stop services, close ports or change settings |
| `patch_mode` | `security` | `all` also installs feature updates |
| `require_pq` | `yes` | Turning it off allows classical TLS and unencrypted SNMPv2c |

Automatic patching of production servers is a trade-off. Hekim's defaults
lean careful:

- **Notify-only by default** (`action = notify`), so a person is at the
  keyboard when anything changes.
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

For a fleet, roll it out in rings: a few hosts with `action = notify` to
see the reports, then canaries with `security`, then everyone.

## Post-quantum status

**Post-quantum ready.** With `require_pq = yes` (the default), every
connection Hekim makes protects its contents against "record now, decrypt
later" attacks:

| Connection | Protection |
|---|---|
| cve.now and CISA feeds (HTTPS) | TLS 1.3, hybrid X25519 + ML-KEM-768 only. Both feeds support it, checked with [PQ Ready](https://pq.akcin.net) |
| SMTP to your mail server | TLS 1.3, hybrid X25519 + ML-KEM-768 only |
| SNMP traps | SNMPv3: HMAC-SHA-512 and AES-256. Symmetric only, nothing for a quantum computer to break |
| Release checksums | SHA-512 (signatures over them are still ECDSA, see below) |

Hekim offers nothing else, so it can't be talked down to classical
cryptography. A server that doesn't support ML-KEM is refused and shows up
as an open item that names the server, so you find out instead of quietly
losing the protection. The test suite checks this by connecting to a
classical-only server and expecting the refusal.

Not post-quantum yet, and outside what Hekim can change:

- **Certificate signatures.** Servers still prove who they are with RSA or
  ECDSA certificates, until public CAs issue ML-DSA ones. That matters only
  against a live attacker who already has a quantum computer, not against
  traffic recorded today.
- **Package signatures.** Your distribution signs its packages with RSA,
  Ed25519 or ECDSA keys, and the package manager checks them. No major
  distribution has moved to post-quantum signatures yet.
- **Release signatures.** Releases are signed with Sigstore and carry
  GitHub build provenance, but both use ECDSA today. The SHA-512 checksums
  are quantum-safe; the signatures over them are not yet. ML-DSA signing
  is planned once the tooling supports it.
- **The local mail hand-off.** Without `smtp_host`, mail goes to the local
  `sendmail`, and your MTA's own TLS settings decide how it travels onward.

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

`hekim mitigate list | apply NAME | revert NAME` manages mitigations (see
above).

```
hekim scan          read-only check, no root; --json, --days N
hekim scan image IMG  the same inside a container image (experimental)
hekim pq            post-quantum check of services on this host
hekim report        report card, badge (--badge) or fleet report (--html)
hekim mcp           read-only MCP server for AI assistants
hekim weekly        page of exploited CVEs in Linux software this week
hekim run           check feeds, then patch or only notify, as 'action' says
hekim apply         install what's waiting now, even on a notify host
hekim status        show the last report
hekim ack CVE-ID    stop reminding about a CVE you checked by hand
hekim test-notify   send a test email and SNMP trap
hekim snmp-info     show the SNMPv3 engine ID and the snmptrapd.conf line
hekim check-config  validate /etc/hekim/hekim.conf
hekim version
```

Options: `-c FILE` for another configuration file, `-dry-run` to change
nothing.

## Credits

Vulnerability data comes from [cve.now](https://cve.now). Its summaries are
CC-BY 4.0, and its source data belongs to each provider. Known-exploited data
also comes from the CISA KEV catalogue. Neither project endorses Hekim.

## License and disclaimer

BSD 3-Clause. See [LICENSE](LICENSE) and [DISCLAIMER.md](DISCLAIMER.md).
Hekim is provided as is, without warranty of any kind. The author and
contributors accept no liability for any outcome of its use.

Made by [Mehmet Akcin](https://mehmet.akcin.net).

Webhook credential files must be root-owned private regular files (0600 or 0400). Webhook delivery refuses redirects and omits secret endpoints from errors.

## Project information

Project overview: [Hekim](https://mehmet.akcin.net/tools/hekim/), an open-source project by [Mehmet Akcin](https://mehmet.akcin.net/).

### Separate read-only scanning from patching

For a scan-only host or an independent security-review schedule, install
`packaging/hekim-scan.service` manually into `/etc/systemd/system/` and
supply a dedicated, non-secret, root-owned, world-readable
`/etc/hekim/scan.conf` with the desired feed settings. Run
`systemctl daemon-reload` and `systemctl start hekim-scan.service`.
The DynamicUser service has no Linux capabilities and a read-only system
filesystem; it does not refresh package lists, patch, or apply mitigations.
Do not put feed keys or notification secrets in the world-readable scan
configuration. Retain the separate privileged patch service only where
automatic patching is intentionally enabled. Verify that the scan reports
the expected packages and feeds on each supported distribution.
