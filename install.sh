#!/usr/bin/env bash
# Installer for virtualmin-mail-mcp-norsotec.
#
#   sudo ./install.sh --url https://mcp.example.com [--install-deps] [--no-fail2ban] [--no-webmin]
#
# Idempotent: re-running upgrades the code and keeps config, secrets and state.
# Every system file it changes is backed up to /root/virtualmin-mail-mcp-backup-<timestamp>/.
set -euo pipefail

URL=""; INSTALL_DEPS=0; FAIL2BAN=1; WEBMIN=1
while [ $# -gt 0 ]; do
  case "$1" in
    --url) URL="$2"; shift 2 ;;
    --install-deps) INSTALL_DEPS=1; shift ;;
    --no-fail2ban) FAIL2BAN=0; shift ;;
    --no-webmin) WEBMIN=0; shift ;;
    -h|--help) sed -n 2,8p "$0"; exit 0 ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
done

SRC="$(cd "$(dirname "$0")" && pwd)"
PREFIX=/opt/virtualmin-mail-mcp
ETC=/etc/virtualmin-mail-mcp
VAR=/var/lib/virtualmin-mail-mcp
LOG=/var/log/virtualmin-mail-mcp
SVC_USER=vmmcp
BACKUP=/root/virtualmin-mail-mcp-backup-$(date +%Y%m%d-%H%M%S)

say() { printf '\n==> %s\n' "$*"; }
backup() { for f in "$@"; do [ -e "$f" ] && { mkdir -p "$BACKUP"; cp -a --parents "$f" "$BACKUP/"; }; done; return 0; }

[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
command -v doveconf >/dev/null || { echo "Dovecot not found" >&2; exit 1; }

say "Checking Python"
python3 -c 'import sys; assert sys.version_info >= (3, 11)' || { echo "Python 3.11+ required" >&2; exit 1; }
if ! python3 -c 'import ensurepip, venv' 2>/dev/null; then
  if [ "$INSTALL_DEPS" = 1 ]; then apt-get install -y python3-venv; else
    echo "python3-venv missing. Install it (apt install python3-venv) or re-run with --install-deps" >&2; exit 1; fi
fi

say "Service user and directories"
id "$SVC_USER" >/dev/null 2>&1 || useradd --system --home-dir "$VAR" --shell /usr/sbin/nologin "$SVC_USER"
install -d -m 0755 "$PREFIX"
install -d -m 0750 -o root -g "$SVC_USER" "$ETC"
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$VAR"
install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$VAR/blocklist-queue" "$VAR/blocklist"
install -d -m 0750 -o "$SVC_USER" -g adm "$LOG"

say "Python package"
[ -x "$PREFIX/venv/bin/python" ] || python3 -m venv "$PREFIX/venv"
"$PREFIX/venv/bin/pip" install --quiet --upgrade pip
"$PREFIX/venv/bin/pip" install --quiet --upgrade "$SRC/service"
ln -sf "$PREFIX/venv/bin/vmmcp-admin" /usr/local/sbin/vmmcp-admin

say "Configuration"
if [ ! -f "$ETC/config.toml" ]; then
  [ -n "$URL" ] || { echo "first install needs --url https://mcp.<your-domain>" >&2; exit 1; }
  case "$URL" in https://*) ;; *) echo "--url must start with https://" >&2; exit 1 ;; esac
  sed "s#https://mcp.example.com#${URL%/}#" "$SRC/packaging/config.toml.example" > "$ETC/config.toml"
  chown root:"$SVC_USER" "$ETC/config.toml"; chmod 0640 "$ETC/config.toml"
elif [ -n "$URL" ]; then
  echo "config.toml exists, --url ignored (edit $ETC/config.toml to change it)"
fi

say "Dovecot master user (localhost only)"
PASSWD=/etc/dovecot/virtualmin-mail-mcp.passwd
CONF=/etc/dovecot/conf.d/99-virtualmin-mail-mcp.conf
if [ ! -s "$ETC/master.secret" ] || [ ! -s "$PASSWD" ]; then
  backup "$PASSWD" "$CONF"
  umask 077
  PW="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40)"
  printf '%s\n' "$PW" > "$ETC/master.secret"
  HASH="$(printf '%s' "$PW" | openssl passwd -6 -stdin)"
  unset PW
  printf 'vmmcp:{SHA512-CRYPT}%s::::::allow_nets=127.0.0.1/32,::1/128\n' "$HASH" > "$PASSWD"
  umask 022
  chown root:"$SVC_USER" "$ETC/master.secret"; chmod 0640 "$ETC/master.secret"
  chown root:dovecot "$PASSWD"; chmod 0640 "$PASSWD"
fi
if ! cmp -s "$SRC/packaging/dovecot-99-virtualmin-mail-mcp.conf" "$CONF"; then
  backup "$CONF"
  install -m 0644 "$SRC/packaging/dovecot-99-virtualmin-mail-mcp.conf" "$CONF"
  if ! doveconf -n >/dev/null 2>&1; then
    echo "doveconf check failed, removing $CONF" >&2; rm -f "$CONF"; exit 1
  fi
  systemctl reload dovecot
fi

say "systemd service"
for unit in virtualmin-mail-mcp.service virtualmin-mail-mcp-blocklist.service virtualmin-mail-mcp-blocklist.path; do
  install -m 0644 "$SRC/packaging/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable --quiet virtualmin-mail-mcp
# Sender blocklist helper: a path unit starts the oneshot root helper on demand.
systemctl enable --quiet --now virtualmin-mail-mcp-blocklist.path
systemctl restart virtualmin-mail-mcp
sleep 2
systemctl is-active --quiet virtualmin-mail-mcp || { journalctl -u virtualmin-mail-mcp -n 30 --no-pager; exit 1; }

if [ "$FAIL2BAN" = 1 ] && command -v fail2ban-client >/dev/null; then
  say "Fail2ban jail"
  touch "$LOG/audit.log"; chown "$SVC_USER":adm "$LOG/audit.log"; chmod 0640 "$LOG/audit.log"
  backup /etc/fail2ban/filter.d/virtualmin-mail-mcp.conf /etc/fail2ban/jail.d/virtualmin-mail-mcp.local
  install -m 0644 "$SRC/packaging/fail2ban/filter.d/virtualmin-mail-mcp.conf" /etc/fail2ban/filter.d/
  install -m 0644 "$SRC/packaging/fail2ban/jail.d/virtualmin-mail-mcp.local" /etc/fail2ban/jail.d/
  if fail2ban-client -t >/dev/null 2>&1; then fail2ban-client reload >/dev/null; else
    echo "fail2ban config test failed - jail files left in place, not reloaded" >&2; fi
fi

if [ "$WEBMIN" = 1 ] && [ -x /usr/share/webmin/install-module.pl ]; then
  say "Webmin module"
  TMP="$(mktemp -d)"
  tar -C "$SRC/webmin" -czf "$TMP/virtualmin-mail-mcp.wbm.gz" virtualmin-mail-mcp
  /usr/share/webmin/install-module.pl "$TMP/virtualmin-mail-mcp.wbm.gz" >/dev/null
  rm -rf "$TMP"
fi

say "Done"
cat <<EOF
Next steps:
 1. Point DNS for the connector host to this server and create it in Virtualmin
    with a Let's Encrypt certificate.
 2. Add the proxy directives from packaging/apache-proxy.conf.example to its SSL
    virtual host, run 'apachectl configtest' and reload Apache.
 3. Webmin -> Servers -> Mail MCP: enable a mailbox, save the credentials.
 4. In Claude: Settings -> Connectors -> Add custom connector -> $(grep -m1 '^public_url' "$ETC/config.toml" | cut -d'"' -f2)/mcp
Backups of changed files (if any): $BACKUP
EOF
