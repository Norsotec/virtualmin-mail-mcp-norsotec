"""Configuration loading.

The config file is TOML, by default /etc/virtualmin-mail-mcp/config.toml.
Secrets are never stored in the config file itself, only paths to files that
hold them (readable by root and the service user only).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_CONFIG = "/etc/virtualmin-mail-mcp/config.toml"

# Redirect URIs used by Claude (claude.ai / claude.com) for custom connectors.
DEFAULT_REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
]


@dataclass
class Config:
    public_url: str = "https://mcp.example.com"
    listen_host: str = "127.0.0.1"
    listen_port: int = 8765
    trusted_proxies: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    allowed_redirect_uris: list[str] = field(default_factory=lambda: list(DEFAULT_REDIRECT_URIS))
    access_token_ttl: int = 3600  # seconds
    refresh_idle_days: int = 90  # grant expires after this many days without use
    refresh_max_days: int = 365  # absolute lifetime of a grant
    login_max_failures: int = 5  # per account / per IP within login_window
    login_window: int = 900  # seconds
    send_confirm_ttl: int = 1800  # seconds a send confirmation link stays valid

    imap_host: str = "127.0.0.1"
    imap_port: int = 143
    imap_starttls: bool = False  # localhost connections count as secure in Dovecot
    imap_master_user: str = "vmmcp"
    imap_master_separator: str = "*"
    imap_master_password_file: str = "/etc/virtualmin-mail-mcp/master.secret"

    smtp_host: str = "127.0.0.1"  # local Postfix; localhost is in mynetworks
    smtp_port: int = 25

    db_path: str = "/var/lib/virtualmin-mail-mcp/state.db"
    audit_log: str = "/var/log/virtualmin-mail-mcp/audit.log"

    max_body_chars: int = 30000
    max_search_results: int = 50

    def master_password(self) -> str:
        return Path(self.imap_master_password_file).read_text(encoding="utf-8").strip()

    @property
    def issuer(self) -> str:
        return self.public_url.rstrip("/")


_SECTIONS = {
    "server": [
        "public_url", "listen_host", "listen_port", "trusted_proxies", "allowed_redirect_uris",
        "access_token_ttl", "refresh_idle_days", "refresh_max_days", "login_max_failures",
        "login_window", "send_confirm_ttl", "max_body_chars", "max_search_results",
    ],
    "imap": {
        "host": "imap_host", "port": "imap_port", "starttls": "imap_starttls",
        "master_user": "imap_master_user", "master_separator": "imap_master_separator",
        "master_password_file": "imap_master_password_file",
    },
    "smtp": {"host": "smtp_host", "port": "smtp_port"},
    "paths": {"db": "db_path", "audit_log": "audit_log"},
}


def load_config(path: str | None = None) -> Config:
    path = path or os.environ.get("VMMCP_CONFIG", DEFAULT_CONFIG)
    cfg = Config()
    p = Path(path)
    if not p.exists():
        return cfg
    data = tomllib.loads(p.read_text(encoding="utf-8"))
    for section, keys in _SECTIONS.items():
        sect = data.get(section, {})
        if isinstance(keys, list):
            keys = {k: k for k in keys}
        for src, dst in keys.items():
            if src in sect:
                setattr(cfg, dst, sect[src])
    if not cfg.public_url.startswith("https://") and not os.environ.get("VMMCP_ALLOW_HTTP"):
        raise ValueError("public_url must use https://")
    return cfg
