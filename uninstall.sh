#!/usr/bin/env bash
# Remove virtualmin-mail-mcp-norsotec.  --purge also deletes state, config, logs and the user.
set -euo pipefail
PURGE=0; [ "${1:-}" = "--purge" ] && PURGE=1
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }

systemctl disable --now virtualmin-mail-mcp virtualmin-mail-mcp-blocklist.path 2>/dev/null || true
rm -f /etc/systemd/system/virtualmin-mail-mcp.service /etc/systemd/system/virtualmin-mail-mcp-blocklist.service \
      /etc/systemd/system/virtualmin-mail-mcp-blocklist.path /usr/local/sbin/vmmcp-admin
systemctl daemon-reload

rm -f /etc/dovecot/conf.d/99-virtualmin-mail-mcp.conf /etc/dovecot/virtualmin-mail-mcp.passwd
doveconf -n >/dev/null && systemctl reload dovecot

if [ -f /etc/fail2ban/jail.d/virtualmin-mail-mcp.local ]; then
  rm -f /etc/fail2ban/jail.d/virtualmin-mail-mcp.local /etc/fail2ban/filter.d/virtualmin-mail-mcp.conf
  fail2ban-client reload >/dev/null 2>&1 || true
fi

[ -d /usr/share/webmin/virtualmin-mail-mcp ] && /usr/share/webmin/delete-module.pl virtualmin-mail-mcp 2>/dev/null || true
rm -rf /opt/virtualmin-mail-mcp

if [ "$PURGE" = 1 ]; then
  rm -rf /etc/virtualmin-mail-mcp /var/lib/virtualmin-mail-mcp /var/log/virtualmin-mail-mcp
  userdel vmmcp 2>/dev/null || true
fi
echo "Removed. Remember to remove the Apache proxy directives and the connector in Claude."
