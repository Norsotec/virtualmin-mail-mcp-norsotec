# Contributing

Thanks for helping! Bug reports, fixes and ideas are all welcome.

## Ground rules

This project hands an AI access to people's mail. Every change is judged first
by one question: **does the mailbox owner stay in control?** Features that let
a client do more without the owner's approval will not be merged, however
convenient. When in doubt, open an issue first and describe the security
impact.

Security problems are reported privately, see [SECURITY.md](SECURITY.md).

## Development setup

```bash
git clone https://github.com/Norsotec/virtualmin-mail-mcp-norsotec.git
cd virtualmin-mail-mcp-norsotec/service
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[test]" ruff
ruff check .
pytest
```

The tests run without Dovecot or Postfix: the mailbox layer is replaced by a
small fake. For changes in `mail.py`, also run the integration tests against a
real Dovecot. A throw-away instance on Debian/Ubuntu is enough
(`apt install dovecot-imapd`); it needs a master user and a test mailbox whose
content may be wiped:

```bash
# dovecot.conf essentials: auth_master_user_separator = *, a master passdb
# (passwd-file, master = yes) and a passwd-file passdb/userdb for "alice"
VMMCP_IT_IMAP=127.0.0.1:10143 VMMCP_IT_LOGIN=alice \
VMMCP_IT_MASTER_FILE=/path/to/master.secret pytest tests/test_imap_integration.py
```

The blocklist helper test switches users and therefore needs root and an
unprivileged test user: `sudo VMMCP_IT_MAIL_USER=alice pytest -k apply_queue`.

## Project layout

| Path | What it is |
|---|---|
| `service/vmmcp/server.py` | MCP tools and HTTP app |
| `service/vmmcp/auth.py` | OAuth authorization server |
| `service/vmmcp/pages.py` | Sign-in and send-confirmation pages |
| `service/vmmcp/mail.py` | IMAP/SMTP access, drafts, replies, forwards, threads, folders, usage |
| `service/vmmcp/attachments.py` | Finding attachments and extracting text safely |
| `service/vmmcp/blocklist.py` | Sender blocklist: validation, queue and the root helper |
| `service/vmmcp/store.py` | SQLite state |
| `service/vmmcp/admin.py` | `vmmcp-admin` CLI |
| `webmin/virtualmin-mail-mcp/` | Webmin module (thin GUI over `vmmcp-admin`) |
| `packaging/` | systemd, Dovecot, Fail2ban and Apache files |
| `docs/` | Architecture notes |

## Style

- Python: `ruff` clean, type hints, docstrings that explain *why*, not just *what*.
- Comments and documentation in English.
- Standard library first; every new dependency needs a good reason.
- Keep the Webmin module logic-free: add features to `vmmcp-admin` and call it.

## Pull requests

- One topic per pull request, with a test for new behaviour.
- Update `CHANGELOG.md` under "Unreleased".
- Update `SECURITY.md` when the change affects authentication, tokens, tools
  or what gets logged.

## Releases

Maintainers bump the version in `service/pyproject.toml`,
`service/vmmcp/__init__.py` and `webmin/virtualmin-mail-mcp/module.info`,
move the "Unreleased" entries to a new version in `CHANGELOG.md`, and push a
tag `vX.Y.Z`. The release workflow builds and publishes the packages.
