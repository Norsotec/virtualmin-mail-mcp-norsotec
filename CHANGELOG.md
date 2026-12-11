# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-11

First public version. Runs in production on the author's own Virtualmin server.

### Added
- MCP server (Streamable HTTP) with the tools `list_folders`, `search_messages`,
  `read_message`, `mark_messages`, `move_messages`, `trash_messages`,
  `create_draft` and `request_send`.
- Built-in OAuth 2.1 authorization server: Dynamic Client Registration limited
  to allowlisted redirect URIs, PKCE, sign-in with MCP password + TOTP,
  hashed tokens, refresh-token rotation with reuse detection, idle and
  absolute connection lifetimes.
- Send modes per mailbox: `off` (default), `confirm` (owner approves each mail
  with a fresh TOTP code) and `direct`.
- Dovecot master user restricted to localhost; sending through local Postfix.
- Webmin module "Mail MCP" (English and German). New credentials come with a
  QR code for the authenticator app.
- `vmmcp-admin` command-line tool.
- Installer and uninstaller, hardened systemd unit, Fail2ban jail, Apache
  proxy example with notes for Virtualmin virtual hosts.
