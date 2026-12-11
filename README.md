# virtualmin-mail-mcp-norsotec

[![CI](https://github.com/Norsotec/virtualmin-mail-mcp-norsotec/actions/workflows/ci.yml/badge.svg)](https://github.com/Norsotec/virtualmin-mail-mcp-norsotec/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

Self-hosted [MCP](https://modelcontextprotocol.io) connector that gives an AI
assistant such as Claude **controlled, human-approved access to mailboxes on a
Virtualmin server** (Dovecot + Postfix), with a Webmin module to manage it.

*(Deutsche Kurzfassung weiter unten.)*

## What the AI can do

| Tool | What it does | Needs |
|---|---|---|
| `list_folders` | List folders with special use (Drafts, Sent, Trash, Junk) | read |
| `search_messages` | Search by text, sender, subject, date, unread, flagged | read |
| `read_message` | Headers, text body (HTML converted, links visible), attachment list, spam/DKIM results | read |
| `mark_messages` | Set or clear read and flagged | write |
| `move_messages` | Move to another folder | write |
| `trash_messages` | Move to Trash (no permanent delete) | write |
| `create_draft` | Save a draft, optionally as a threaded reply | write |
| `request_send` | Send a draft: off / after owner confirmation / direct | send mode |

## Security in short

- OAuth 2.1 + PKCE, redirect URIs limited to Claude's callbacks.
- Every connection needs the owner: separate MCP password **and** an
  authenticator (TOTP) code. No AI can complete that alone.
- Tokens hashed at rest, refresh-token rotation with theft detection,
  connections expire after 90 days idle, revocable at any time.
- Sending is off by default; the recommended `confirm` mode sends only after
  the owner approves the exact mail with a fresh TOTP code.
- Unprivileged, sandboxed service; localhost-only Dovecot master user;
  Fail2ban jail; audit log without message contents.

Full details and honest limits: [SECURITY.md](SECURITY.md). How the pieces fit
together: [docs/architecture.md](docs/architecture.md).

## Requirements

- Virtualmin/Webmin on Debian or Ubuntu, Dovecot 2.3, Postfix
- Python 3.11+ with `python3-venv`
- A host name for the connector (e.g. `mcp.example.com`) with a TLS certificate
- Apache with `mod_proxy` and `mod_proxy_http` (default in Virtualmin)

## Install

```bash
git clone https://github.com/Norsotec/virtualmin-mail-mcp-norsotec.git
cd virtualmin-mail-mcp-norsotec
sudo ./install.sh --url https://mcp.example.com
```

The installer:

1. creates the system user `vmmcp`, a virtualenv in `/opt/virtualmin-mail-mcp`
   and the config `/etc/virtualmin-mail-mcp/config.toml`,
2. creates a random Dovecot master user restricted to localhost
   (`/etc/dovecot/conf.d/99-virtualmin-mail-mcp.conf`), checks the Dovecot
   config and reloads Dovecot,
3. installs and starts the hardened systemd service (listens on 127.0.0.1:8765),
4. adds a Fail2ban jail for the login page,
5. installs the Webmin module **Servers → Mail MCP**.

Changed system files are backed up to `/root/virtualmin-mail-mcp-backup-*`.

Then:

1. In Virtualmin create the connector host with a Let's Encrypt certificate and
   add the directives from [`packaging/apache-proxy.conf.example`](packaging/apache-proxy.conf.example)
   to its SSL virtual host. `apachectl configtest`, reload Apache.
2. Webmin → Servers → **Mail MCP** → choose a mailbox → *Enable*. Save the MCP
   password and add the authenticator secret to your authenticator app (on a
   phone the link opens the app directly). They are shown only once.
3. Claude → Settings → Connectors → *Add custom connector* →
   `https://mcp.example.com/mcp`. Sign in with mailbox address, MCP password and
   authenticator code.

## Command line

```bash
vmmcp-admin list
vmmcp-admin enable <login> --email user@example.com [--send-mode off|confirm|direct] [--read-only]
vmmcp-admin set <login> --send-mode confirm --write on --enabled on
vmmcp-admin reset-credentials <login>
vmmcp-admin grants [<login>]
vmmcp-admin revoke --grant <id> | --login <login> | --all
vmmcp-admin log --lines 100
vmmcp-admin check <login>
```

## Uninstall

```bash
sudo ./uninstall.sh            # keeps state and config
sudo ./uninstall.sh --purge    # also removes state, config, logs and the service user
```

## About

Written and maintained by **Thomas Norek**. I run NORSOTEC, a small IT company
in Austria, and host mail for customers on Virtualmin. I built this because I
wanted an AI assistant to help with my own inbox without handing it the
mailbox password or letting it send mail on its own. It runs in production on
my own server, and I publish it in case it is useful to other Virtualmin
admins. Issues and pull requests are welcome.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## Deutsch (Kurzfassung)

Selbst gehosteter MCP-Connector für Virtualmin: KI-Assistenten wie Claude
bekommen Zugriff auf ausgewählte Postfächer, aber **nur nach Bestätigung durch
den Inhaber** (eigenes MCP-Passwort plus Authenticator-Code). Senden ist
standardmäßig aus; im Modus „Bestätigung“ wird jede Mail erst nach Freigabe mit
einem frischen Authenticator-Code verschickt. Verwaltung im Webmin unter
**Server → Mail-MCP**. Details zur Sicherheit: [SECURITY.md](SECURITY.md).

Entwickelt von Thomas Norek (Inhaber von NORSOTEC) für den eigenen
Mailserver und als Open Source veröffentlicht.

## License

MIT, © Thomas Norek. See [LICENSE](LICENSE).
