# Security policy

## Supported versions

Only the latest release of Hekim receives security fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Report it privately through GitHub: open the **Security** tab of
[this repository](https://github.com/mhmtkcn/hekim/security) and choose
**Report a vulnerability**. Include the version (`hekim version`), how to
reproduce the problem, and what an attacker could do with it.

You should get a first reply within 7 days. Once a fix is ready, it ships in
a new release, and the advisory is published with credit to you unless you
prefer otherwise.

## Things to know

Hekim runs as root because package managers need root. It only executes
the system's own package manager and reads two HTTPS feeds. Feed contents
are used to decide what to report and which already-published distribution
updates to install. A feed can't make Hekim install a package that isn't
already installed or come from somewhere other than your configured
repositories, and a feed can't make it run a mitigation: those come only
from rule files owned by root and not writable by anyone else.
