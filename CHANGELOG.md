# Changelog

All notable changes to Hekim are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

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
