# Changelog

All notable changes to Hekim are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [1.4.0] - 2026-12-10

House calls, without the house call.

### Added
- `hekim scan`: read-only check in seconds, no root, no config, writes nothing; `--json`, `--days N`, `--refresh`
- `hekim scan image NAME` (experimental): the same check inside a container image, via docker or podman
- `hekim report`: HTML report card, SVG badge, and fleet report from many hosts' `report.json`; every run now writes `report.json`
- Score and grade (0-100, A-F), "exploited still open" count, and time to fix (median hours a critical CVE stayed open)
- Webhooks: Slack, Microsoft Teams (Workflows), Discord, PagerDuty (trigger and resolve) and generic JSON, from a root-only `webhook_file`; URLs are redacted from logs
- Prometheus metrics through node_exporter's textfile collector, and a Grafana dashboard
- `hekim pq`: post-quantum check of TLS, SMTP STARTTLS and SSH services on the host; tested against OpenSSH 9.6 (post-quantum) and OpenSSL 3.0 (classical)
- `hekim mcp`: read-only Model Context Protocol server with four tools for AI assistants
- `hekim weekly`: public page of critical and exploited CVEs in Linux software, published weekly
- **Fixed:** the cve.now feed. Its API refuses `since` combined with filters, so earlier versions got an error from cve.now on every run and relied on the CISA feed alone (the error was reported as an open item). Hekim now reads everything since the last run and filters on its own side, using the `kev`, `statedSeverity`, `cvss` and `product` fields on each entry
- **Changed:** on distributions that can't confirm a fix per CVE (Debian, Alpine, Arch), only exploited CVEs become "check CVE" items, so a busy week of critical kernel CVEs doesn't flood every host
- Release pipeline: static binaries for 7 architectures, .deb, .rpm, .apk and Arch packages, SHA-512 sums, Sigstore signatures and build provenance

## [1.3.0] - 2026-12-10

First, do no harm.

### Added
- Mitigations for exploited CVEs with no distribution fix yet: change a setting (drop-in file + reload), limit a port with nftables, stop a service, or run a command, each with an automatic undo. Off by default (`mitigations = off`); `notify` reports, `auto` applies. Rules come only from root-owned files in `/etc/hekim/mitigations.d`, never from feeds
- Hard limits no rule can override: SSH, databases, DNS, routing, networking, container runtimes and web servers are never stopped; port 22 is never firewalled; files Hekim didn't create are never overwritten
- `hekim mitigate list | apply NAME | revert NAME`
- Example rules: OpenSSH regreSSHion workaround, stopping cups-browsed, a port-limit template
- Reports for unfixed CVEs show CISA's required action and the vendor advisory or upstream patch link
- DISCLAIMER.md, and a caution in the log whenever an automatic setting is on

### Changed
- **The default is now `action = notify`.** Nothing changes on a server until someone opts in. The installer defaults to notify and asks you to type `yes` before turning on automatic patching
- Hosts with `action = patch` in their configuration keep patching as before

## [1.2.0] - 2026-12-10

Bedside manner for the quantum age.

### Added
- `require_pq` (on by default): HTTPS and SMTP accept only TLS 1.3 with hybrid X25519 + ML-KEM-768; a classical-only server is refused and reported, never silently downgraded
- SNMPv3 traps with HMAC-SHA-512 (usmHMAC384SHA512AuthProtocol, RFC 7860) and AES-256, the new default; checked against net-snmp 5.9 snmptrapd and pysnmp 7, both of which drop traps sent with the wrong keys
- `hekim snmp-info` prints the engine ID and the exact snmptrapd.conf lines
- Tests that refuse a classical-only TLS server and decrypt and verify SNMPv3 messages

### Changed
- SNMPv2c needs `snmp_version = 2c` and `require_pq = no`, because it sends traps unencrypted
- `make dist` writes SHA-512 checksums

## [1.1.0] - 2026-12-10

Some patients prefer to hear the diagnosis before the treatment.

### Added
- `action = notify`: install nothing, list every waiting update (and the CVEs it fixes) in the login notice, email and SNMP trap
- `hekim apply`: a person installs what is waiting with one command, even on a notify host
- The installer asks "patch or notify?", or takes `--patch` / `--notify`
- Reports name the critical CVEs each waiting or held-back package fixes
- The login notice shows the first 15 items and points to `hekim status` for the rest
- The cve.now API key is read from `/etc/hekim/cvenow.key` when present, no setting needed

### Changed
- `patch_mode` now only chooses `security` or `all`; `patch_mode = none` still works and means `action = notify`

## [1.0.0] - 2026-12-10

The first round of house calls.

### Added
- Twice-daily runs (systemd timer or cron) with random delay across a fleet
- Critical CVEs from cve.now and the CISA KEV catalogue, matched against installed packages
- Security patching with apt, dnf, dnf5, yum, zypper, apk and pacman; `patch_mode` security, all or none; `exclude` globs
- Checks its own work: anything still pending, held back, unfixed or waiting for a reboot becomes an open item
- Login notice in `/etc/motd.d` or a fenced block in `/etc/motd`
- Email over SMTP (STARTTLS required by default, 465 implicit TLS) or local sendmail, without flooding the inbox
- SNMPv2c traps `hekimPatchPending` / `hekimPatchCleared` with HEKIM-MIB
- Optional reboots inside a maintenance window, `-dry-run`, `hekim ack`, `hekim status`, `hekim test-notify`
