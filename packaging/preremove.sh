#!/bin/sh
if [ -d /run/systemd/system ]; then
    systemctl disable --now hekim.timer >/dev/null 2>&1 || true
fi
# Remove the login notice Hekim wrote, if any.
rm -f /etc/motd.d/90-hekim
exit 0
