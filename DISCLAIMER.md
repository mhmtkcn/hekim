# Disclaimer

**Read this before you turn on automatic patching, automatic reboots or
mitigations.**

Hekim is free, open-source software provided **"as is", without warranty
of any kind**, express or implied, including but not limited to the
warranties of merchantability, fitness for a particular purpose and
non-infringement. This repeats and does not replace the terms in
[LICENSE](LICENSE) (BSD 3-Clause), which govern.

In no event shall the author or contributors be liable for any claim,
damages or other liability, whether in contract, tort or otherwise, arising
from, out of or in connection with Hekim or its use. That includes, without
limitation, outages, data loss, security incidents, lost revenue, and any
harm caused by updates, reboots, stopped services, firewall rules or
configuration changes, whether Hekim made them on its own or a person ran a
command Hekim suggested.

## What that means in practice

- **You decide what Hekim may change, and you're responsible for it.**
  Out of the box it changes nothing: `action = notify`, `auto_reboot = no`
  and `mitigations = off`. Every setting that lets it act on its own has
  to be turned on deliberately in `/etc/hekim/hekim.conf`.
- **Test before production.** Run `hekim -dry-run run`, then try any
  automatic setting on servers you can afford to lose before you use it on
  ones you can't.
- **Have a way back.** Backups, snapshots and console access are your
  responsibility. Hekim doesn't roll back updates.
- **Mitigation rules are yours.** Hekim only runs rules that someone with
  root access wrote and placed on the server. The examples in this
  repository are examples, not advice for your environment.
- **Feeds can be wrong.** Vulnerability data comes from third parties
  (cve.now, CISA, your distribution). It can be late, incomplete or
  mistaken. Hekim's reports are a starting point for a person's judgment,
  not a replacement for it.
- **Not professional advice.** Nothing in Hekim, its documentation or its
  reports is legal, compliance or security-consulting advice.

If you don't accept these terms, don't use Hekim.
