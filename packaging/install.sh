#!/bin/sh
# Install Hekim from a built binary.
#
#   ./packaging/install.sh [--patch | --notify] [path/to/hekim]
#
#   --notify  only tell people; they install with: sudo hekim apply (default)
#   --patch   install security updates automatically (at your own risk)
#
# Without either flag, it asks when run in a terminal and picks --notify
# when it can't ask. Works with systemd (timer) or without it (cron).
#
# Hekim is provided as is, without warranty of any kind. See DISCLAIMER.md.
set -eu

ACTION=""
BIN=./hekim
for a in "$@"; do
    case "$a" in
        --patch) ACTION=patch ;;
        --notify) ACTION=notify ;;
        -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
        *) BIN=$a ;;
    esac
done
HERE=$(cd "$(dirname "$0")" && pwd)

[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binary not found: $BIN (build it with: make)" >&2; exit 1; }

if [ -z "$ACTION" ] && [ -t 0 ] && [ ! -f /etc/hekim/hekim.conf ]; then
    echo "How should Hekim handle security updates on this host?"
    echo "  1) notify  only tell me; I'll install them with 'sudo hekim apply'"
    echo "  2) patch   install them automatically and tell me what it couldn't fix"
    printf "Choose 1 or 2 [1]: "
    read -r ans || ans=1
    case "$ans" in
        2|p|patch)
            echo
            echo "CAUTION: automatic patching changes this server without asking. An update"
            echo "can restart services or change how they behave. Hekim is provided as is,"
            echo "without warranty of any kind, and you use this setting at your own risk"
            echo "(see DISCLAIMER.md)."
            printf "Type 'yes' to turn on automatic patching: "
            read -r ok || ok=no
            if [ "$ok" = "yes" ]; then ACTION=patch; else ACTION=notify; echo "Keeping notify-only."; fi
            ;;
        *) ACTION=notify ;;
    esac
fi
if [ "$ACTION" = "patch" ]; then
    echo "note: automatic patching is on for this host (at your own risk; see DISCLAIMER.md)"
fi

install -d -m 0755 /usr/local/sbin
install -m 0755 "$BIN" /usr/local/sbin/hekim
install -d -m 0750 /etc/hekim /var/lib/hekim
install -d -m 0755 /etc/hekim/mitigations.d
if [ ! -f /etc/hekim/hekim.conf ]; then
    install -m 0640 "$HERE/hekim.conf" /etc/hekim/hekim.conf
    sed -i "s/^action = notify$/action = ${ACTION:-notify}/" /etc/hekim/hekim.conf
    echo "action = ${ACTION:-notify}"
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
    sed 's|/usr/sbin/hekim|/usr/local/sbin/hekim|' "$HERE/hekim.service" > /etc/systemd/system/hekim.service
    chmod 0644 /etc/systemd/system/hekim.service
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
