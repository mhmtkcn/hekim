#!/bin/sh
# Install Hekim from a built binary: ./packaging/install.sh [path/to/hekim]
# Works with systemd (timer) or without it (cron).
set -eu

BIN=${1:-./hekim}
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binary not found: $BIN (build it with: make)" >&2; exit 1; }

install -d -m 0755 /usr/local/sbin
install -m 0755 "$BIN" /usr/local/sbin/hekim
install -d -m 0750 /etc/hekim /var/lib/hekim
[ -f /etc/hekim/hekim.conf ] || install -m 0640 "$HERE/hekim.conf" /etc/hekim/hekim.conf

if [ -d /run/systemd/system ]; then
    install -m 0644 "$HERE/hekim.service" /etc/systemd/system/hekim.service
    install -m 0644 "$HERE/hekim.timer" /etc/systemd/system/hekim.timer
    systemctl daemon-reload
    systemctl enable --now hekim.timer
    echo "installed; next runs:"
    systemctl list-timers hekim.timer --no-pager || true
else
    install -d /etc/cron.d
    install -m 0644 "$HERE/hekim.cron" /etc/cron.d/hekim
    if [ -d /etc/crontabs ] && ! [ -d /etc/cron.d ]; then
        echo "note: this cron reads /etc/crontabs/root; add the line from $HERE/hekim.cron there (without the user field)"
    fi
    echo "installed with cron (/etc/cron.d/hekim)"
fi

/usr/local/sbin/hekim -c /etc/hekim/hekim.conf check-config
echo "edit /etc/hekim/hekim.conf, then try: hekim -dry-run run"
