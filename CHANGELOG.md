# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project uses [Semantic Versioning](https://semver.org/).

## [0.2.1] - 2026-12-15

### Fixed
- Stopping or restarting the service no longer hangs. Open MCP streaming
  connections kept uvicorn waiting until systemd killed it after 90 seconds;
  now they are closed after 5 seconds (`timeout_graceful_shutdown`), and the
  unit has `TimeoutStopSec=20` as a safety net.

## [0.2.0] - 2026-12-15

### Added
- `create_reply_draft`: reply or reply-all as a draft, with recipients, `Re:`
  subject, thread headers and a quote of the original filled in (German or
  English quote line).
- `create_forward_draft`: forward as a draft, including the original's
  attachments (up to 25 MB). Like every draft it is only sent through
  `request_send`, so in `confirm` mode the owner approves it first.
- `get_attachment`: read attachments. PDF (text layer), DOCX, XLSX, ODT/ODS,
  text, CSV, HTML, calendar files and attached emails come back as text;
  PNG/JPEG/GIF/WEBP come back as images the model can look at. ZIP bombs and
  XML entity tricks are refused (`defusedxml`, size limits).
- `get_conversation`: the whole thread of a message across folders (received
  mail and own replies from Sent), oldest first, duplicates removed.
- `create_folder` and `rename_folder` (system folders are protected; there is
  still no way to delete a folder).
- `get_mailbox_usage`: size per folder, quota (IMAP QUOTA) and the largest
  messages, for clean-ups.
- `block_sender`, `unblock_sender`, `list_blocked_senders`: manage the
  mailbox's SpamAssassin `blocklist_from` entries. A small root helper started
  by a systemd path unit applies the changes as the mailbox user; whole
  freemail domains and the mailbox's own domain cannot be blocked.
- `read_message` lists attachments in nested multiparts too and gives each an
  `index` and a `readable` flag.
- Webmin: status of the blocklist helper on the main page.
- Integration tests against a real Dovecot (`tests/test_imap_integration.py`,
  enabled with `VMMCP_IT_IMAP`).

### Changed
- Sign-in and send-confirmation pages redesigned for phones: larger touch
  targets, one-time-code autofill, dark mode, email preview with attachment
  list, clear result pages. Still no JavaScript and the same strict CSP.
- The send-confirmation fingerprint now covers attachments, so swapping an
  attachment after the request voids the link.

### Fixed
- Error messages of tools (e.g. "Target folder does not exist") now reach the
  model. Before, the MCP SDK replaced them with a generic "Error executing tool".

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
