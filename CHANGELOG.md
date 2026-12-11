# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- New credentials are shown with a QR code for the authenticator app, and the
  secret is grouped in blocks of four with a hint that base32 has no 0 or 1.

### Fixed
- Webmin module: the mailbox drop-down was empty because Virtualmin only fills
  in email addresses when virtual users are loaded.
- Installer: the final hint printed a comment line instead of the connector URL.

### Documentation
- Apache example: on Virtualmin the OAuth discovery lines must come before
  Virtualmin's `ProxyPass /.well-known !`, otherwise discovery returns 404.
- Apache example no longer needs `mod_headers`.

## [0.1.0] - 2026-12-11

First public version.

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
- Webmin module "Mail MCP" (English and German).
- `vmmcp-admin` command-line tool.
- Installer and uninstaller, hardened systemd unit, Fail2ban jail, Apache
  proxy example.
