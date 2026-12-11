#!/bin/sh
# Hekim ships notify-only: the timer reads the feeds twice a day and
# reports; it installs nothing until you set action = patch yourself.
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now hekim.timer >/dev/null 2>&1 || true
fi
cat <<'MSG'
Hekim is installed in notify-only mode: it reports, it changes nothing.
  Try it now:     hekim scan
  Configure:      /etc/hekim/hekim.conf
  Read first:     https://github.com/mhmtkcn/hekim/blob/main/DISCLAIMER.md
Provided as is, without warranty of any kind.
MSG
if [ ! -d /run/systemd/system ]; then
    echo "No systemd: schedule 'hekim run' twice a day with cron, e.g. 0 6,18 * * * /usr/sbin/hekim run"
fi
exit 0
