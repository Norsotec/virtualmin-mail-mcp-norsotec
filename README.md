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
| `get_conversation` | Whole thread of a message across folders (incl. own replies in Sent) | read |
| `get_attachment` | Read an attachment: PDF, Word, Excel, OpenDocument, text, CSV, attached emails as text; images as images | read |
| `get_mailbox_usage` | Size per folder, quota and the largest messages | read |
| `mark_messages` | Set or clear read and flagged | write |
| `move_messages` | Move to another folder | write |
| `trash_messages` | Move to Trash (no permanent delete) | write |
| `create_folder` / `rename_folder` | Create or rename folders (system folders protected, no delete) | write |
| `create_draft` | Save a new draft | write |
| `create_reply_draft` | Reply / reply-all as a draft with quote and thread headers | write |
| `create_forward_draft` | Forward as a draft, attachments included | write |
| `block_sender` / `unblock_sender` | Put a sender or domain on the mailbox's SpamAssassin blocklist (or take it off) | write |
| `list_blocked_senders` | Show the blocklist | read |
| `request_send` | Send a draft: off / after owner confirmation / direct | send mode |

Replies and forwards are always drafts. Nothing leaves the server without
`request_send`, and in the recommended `confirm` mode not without the owner's
authenticator code.

<p align="center">
  <img src="docs/images/login.png" width="260" alt="Sign-in page">
  <img src="docs/images/confirm.png" width="260" alt="Send confirmation page">
  <img src="docs/images/login-dark.png" width="260" alt="Sign-in page in dark mode">
</p>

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

- Virtualmin/Webmin on Debian or Ubuntu (tested on Ubuntu 24.04), Dovecot 2.3, Postfix
- Python 3.11+ with `python3-venv` (the installer can add it with `--install-deps`)
- A host name for the connector, e.g. `mcp.example.com`, pointing to the server
- Apache with `mod_proxy` and `mod_proxy_http` (default in Virtualmin)
- Root access, and about ten minutes

## Install

### 1. DNS

Create an `A` (and optionally `AAAA`) record for the connector host, e.g.
`mcp.example.com`, pointing to your Virtualmin server. If you use Cloudflare,
leave the proxy off (grey cloud) so Let's Encrypt and long-running MCP
requests work without surprises.

### 2. Run the installer

```bash
git clone https://github.com/Norsotec/virtualmin-mail-mcp-norsotec.git
cd virtualmin-mail-mcp-norsotec
sudo ./install.sh --url https://mcp.example.com --install-deps
```

The installer:

1. creates the system user `vmmcp`, a virtualenv in `/opt/virtualmin-mail-mcp`
   and the config `/etc/virtualmin-mail-mcp/config.toml`,
2. creates a random Dovecot master user restricted to localhost
   (`/etc/dovecot/conf.d/99-virtualmin-mail-mcp.conf`), checks the Dovecot
   config and reloads Dovecot,
3. installs and starts the hardened systemd service (listens on 127.0.0.1:8765),
4. adds a Fail2ban jail for the login page (`--no-fail2ban` to skip),
5. installs the Webmin module **Servers → Mail MCP** (`--no-webmin` to skip).

Changed system files are backed up to `/root/virtualmin-mail-mcp-backup-*`.
Check it with `vmmcp-admin check <any-mailbox-login>`; `imap_ok: True` means
the service can reach Dovecot.

### 3. Publish it through Apache

Create the connector host as a Virtualmin sub-server and get a certificate:

```bash
virtualmin create-domain --domain mcp.example.com --parent example.com --dir --web --ssl --logrotate
virtualmin generate-letsencrypt-cert --domain mcp.example.com
```

Then add the directives from
[`packaging/apache-proxy.conf.example`](packaging/apache-proxy.conf.example)
to the `:443` virtual host in `/etc/apache2/sites-available/mcp.example.com.conf`.

> **Important on Virtualmin:** its virtual hosts contain
> `ProxyPass /.well-known !` for Let's Encrypt. Apache uses the first matching
> `ProxyPass`, so the two `/.well-known/oauth-*` lines must be placed **above**
> that line. Otherwise OAuth discovery returns 404 and Claude cannot connect.

```bash
apachectl configtest && systemctl reload apache2
curl https://mcp.example.com/.well-known/oauth-authorization-server   # should print JSON
```

### 4. Give a mailbox AI access

Webmin → **Servers → Mail MCP** → choose the mailbox and the send mode
(*confirmation link + authenticator code* is recommended) → **Enable and create
credentials**. The page shows, **only once**:

- an **MCP password**: store it in your password manager. It is not the
  mailbox password and is only used for this connector;
- a **QR code**: scan it with any authenticator app (Microsoft Authenticator,
  Google Authenticator, Aegis, 1Password, Bitwarden ...). If you type the
  secret instead: it only contains A-Z and 2-7, so a "0" is always the letter O.

### 5. Connect Claude

Claude → **Settings → Connectors → Add custom connector**:

- URL: `https://mcp.example.com/mcp`
- OAuth client: *automatic registration (DCR)*

Click **Connect**. Your own login page opens: mailbox address, MCP password and
the current authenticator code, then **Allow**. The connector is now available
in all your chats and projects. In the connector settings, set `request_send`
to *always ask*.

Try it: *"Show me the last five mails in my inbox."* Every access is listed in
Webmin under **Audit log**, and **All AI connections** lets you cut off a
connection at any time.

### 6. Sender blocklist (optional)

`block_sender` writes `blocklist_from` lines into the mailbox user's
SpamAssassin preferences (`~/.spamassassin/user_prefs`). Mail from those
senders still arrives but is scored as spam, so your spam filter files it in
the spam folder. The installer sets this up; you only need SpamAssassin with
per-user preferences, which is the Virtualmin default.

How it works: the sandboxed service cannot write into home directories, so it
drops a request into `/var/lib/virtualmin-mail-mcp/blocklist-queue/`. The path
unit `virtualmin-mail-mcp-blocklist.path` starts a short-lived root helper that
reads the request as `vmmcp`, edits `user_prefs` **as the mailbox user**, and
reports back. Entries added by the assistant live in a marked block; lines you
wrote yourself are left alone (they are listed, and `unblock_sender` can remove
them). The previous file is kept as `user_prefs.bak-vmmcp`.

Settings (in `config.toml`, section `[blocklist]`): `enabled`, `user_prefs`
(path relative to the home directory), `directive` (`blocklist_from` for
SpamAssassin 4, `blacklist_from` for 3.4). If your mail homes are not under
`/home`, add their location to `ReadWritePaths=` in
`virtualmin-mail-mcp-blocklist.service`.

Check it with `systemctl status virtualmin-mail-mcp-blocklist.path`.

## Upgrade

```bash
cd virtualmin-mail-mcp-norsotec
git pull
sudo ./install.sh
```

Config, credentials and connections are kept; Claude stays connected. After an
upgrade that adds tools, open a new chat so Claude loads the new tool list.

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
vmmcp-admin apply-blocklists      # normally started by systemd, see above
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
einem frischen Authenticator-Code verschickt.

Die KI kann Mails suchen, lesen und ordnen, ganze Konversationen über alle
Ordner ansehen, Anhänge lesen (PDF, Word, Excel, OpenDocument, Bilder,
angehängte Mails), Antworten und Weiterleitungen als Entwurf anlegen, Ordner
anlegen und umbenennen, die Postfachgröße samt größter Mails anzeigen und
Absender auf die SpamAssassin-Blockliste setzen. Gesendet wird immer nur über
`request_send`. Die Anmelde- und Freigabeseiten sind fürs Handy gebaut
(inklusive Dark Mode). Verwaltung im Webmin unter
**Server → Mail-MCP**. Details zur Sicherheit: [SECURITY.md](SECURITY.md).

Entwickelt von Thomas Norek (Inhaber von NORSOTEC) für den eigenen
Mailserver und als Open Source veröffentlicht. Wenn dir das Projekt hilft,
freue ich mich über einen Stern oder eine kleine
[Unterstützung über GitHub Sponsors](https://github.com/sponsors/Norsotec).

## Support the project

This project is free and stays free. If it saves you time or helps you run your
server more safely, you are welcome to
[sponsor me on GitHub](https://github.com/sponsors/Norsotec). It helps me keep
the project maintained and up to date with new MCP and Virtualmin versions.
A star on the repository or a short note about how you use it is just as
appreciated.

## License

MIT, © Thomas Norek. See [LICENSE](LICENSE).
