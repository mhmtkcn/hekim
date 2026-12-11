#!/bin/sh
# Install Hekim from a built binary.
#
#   ./packaging/install.sh [--patch | --notify] [path/to/hekim]
#
#   --patch   install security updates automatically (default)
#   --notify  only tell people; they install with: sudo hekim apply
#
# Without either flag, it asks when run in a terminal and picks --patch
# when it can't ask. Works with systemd (timer) or without it (cron).
set -eu

ACTION=""
BIN=./hekim
for a in "$@"; do
    case "$a" in
        --patch) ACTION=patch ;;
        --notify) ACTION=notify ;;
        -h|--help) sed -n '2,10p' "$0"; exit 0 ;;
        *) BIN=$a ;;
    esac
done
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binary not found: $BIN (build it with: make)" >&2; exit 1; }

if [ -z "$ACTION" ] && [ -t 0 ] && [ ! -f /etc/hekim/hekim.conf ]; then
    echo "How should Hekim handle security updates on this host?"
    echo "  1) patch   install them automatically and tell me what it couldn't fix"
    echo "  2) notify  only tell me; I'll install them with 'sudo hekim apply'"
    printf "Choose 1 or 2 [1]: "
    read -r ans || ans=1
    case "$ans" in 2|n|notify) ACTION=notify ;; *) ACTION=patch ;; esac
fi

install -d -m 0755 /usr/local/sbin
install -m 0755 "$BIN" /usr/local/sbin/hekim
install -d -m 0750 /etc/hekim /var/lib/hekim
if [ ! -f /etc/hekim/hekim.conf ]; then
    install -m 0640 "$HERE/hekim.conf" /etc/hekim/hekim.conf
    sed -i "s/^action = patch$/action = ${ACTION:-patch}/" /etc/hekim/hekim.conf
    echo "action = ${ACTION:-patch}"
elif [ -n "$ACTION" ]; then
    if grep -q '^action *=' /etc/hekim/hekim.conf; then
        sed -i "s/^action *=.*/action = $ACTION/" /etc/hekim/hekim.conf
    else
        printf '\naction = %s\n' "$ACTION" >> /etc/hekim/hekim.conf
    fi
    echo "action = $ACTION (updated in /etc/hekim/hekim.conf)"
else
    echo "kept existing /etc/hekim/hekim.conf"
fi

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
    if [ -d /etc/crontabs ]; then
        echo "note: if this cron reads /etc/crontabs/root, add the line from $HERE/hekim.cron there (without the user field)"
    fi
    echo "installed with cron (/etc/cron.d/hekim)"
fi

/usr/local/sbin/hekim -c /etc/hekim/hekim.conf check-config
[ -f /etc/hekim/cvenow.key ] || echo "tip: put a cve.now API key in /etc/hekim/cvenow.key (chmod 600) to look back 90 days instead of 3"
echo "try it: hekim -dry-run run"
