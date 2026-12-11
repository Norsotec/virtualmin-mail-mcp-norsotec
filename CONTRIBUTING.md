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
small fake. For changes in `mail.py`, please also test against a real Dovecot
(a throwaway Virtualmin VM works well) and say so in the pull request.

## Project layout

| Path | What it is |
|---|---|
| `service/vmmcp/server.py` | MCP tools and HTTP app |
| `service/vmmcp/auth.py` | OAuth authorization server |
| `service/vmmcp/pages.py` | Sign-in and send-confirmation pages |
| `service/vmmcp/mail.py` | IMAP/SMTP access |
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
