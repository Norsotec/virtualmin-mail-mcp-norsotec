"""Configuration loading.

The service reads a single TOML file, by default
``/etc/virtualmin-mail-mcp/config.toml`` (override with ``--config`` or the
``VMMCP_CONFIG`` environment variable). Every setting has a safe default, so
the file only needs to contain what differs from them - usually just
``public_url``.

Secrets never live in the config file itself. The file only holds *paths* to
secret files, which are readable by root and the service group only. That way
the config can be shown in the Webmin module or pasted into a bug report
without leaking anything.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

#: Location of the config file when nothing else is given.
DEFAULT_CONFIG = "/etc/virtualmin-mail-mcp/config.toml"

#: OAuth redirect URIs used by Claude (claude.ai and claude.com) for custom
#: connectors. Authorization codes are only ever sent to URIs on this list,
#: which is what stops an attacker from registering their own client and
#: harvesting codes. Add other trusted MCP clients here if you need them.
DEFAULT_REDIRECT_URIS = [
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
]


@dataclass
class Config:
    """All runtime settings. Field names match the TOML keys (see ``_SECTIONS``)."""

    # --- [server] ---------------------------------------------------------
    #: Public HTTPS base URL of the connector. The MCP endpoint is ``<public_url>/mcp``
    #: and this value is also the OAuth issuer, so it must match what clients see.
    public_url: str = "https://mcp.example.com"
    #: Where the service listens. Keep it on localhost; Apache terminates TLS.
    listen_host: str = "127.0.0.1"
    listen_port: int = 8765
    #: Peers whose ``X-Forwarded-For`` header we trust to tell us the real client IP.
    trusted_proxies: list[str] = field(default_factory=lambda: ["127.0.0.1", "::1"])
    #: Redirect URIs a client may register (see ``DEFAULT_REDIRECT_URIS``).
    allowed_redirect_uris: list[str] = field(default_factory=lambda: list(DEFAULT_REDIRECT_URIS))
    #: Lifetime of an access token in seconds. Short on purpose; clients refresh silently.
    access_token_ttl: int = 3600
    #: A connection ends after this many days without any use.
    refresh_idle_days: int = 90
    #: A connection ends after this many days no matter what; the owner signs in again.
    refresh_max_days: int = 365
    #: Failed sign-ins allowed per account inside ``login_window`` (twice that per IP).
    login_max_failures: int = 5
    login_window: int = 900
    #: How long a "please confirm this email" link stays valid, in seconds.
    send_confirm_ttl: int = 1800
    #: Upper bound for message bodies returned to the model, in characters.
    max_body_chars: int = 30000
    #: Upper bound for search results per call.
    max_search_results: int = 50

    # --- [imap] -----------------------------------------------------------
    imap_host: str = "127.0.0.1"
    imap_port: int = 143
    #: Dovecot treats connections from localhost as secure, so STARTTLS is
    #: not needed for the default setup. Enable it if IMAP runs elsewhere.
    imap_starttls: bool = False
    #: Dovecot master user. We log in as ``<mailbox><separator><master_user>``.
    imap_master_user: str = "vmmcp"
    imap_master_separator: str = "*"
    #: File holding the master user's password (created by install.sh).
    imap_master_password_file: str = "/etc/virtualmin-mail-mcp/master.secret"  # noqa: S105 - a path, not a password

    # --- [smtp] -----------------------------------------------------------
    #: Local Postfix. 127.0.0.1 is in ``mynetworks`` on a standard Virtualmin
    #: box, so no SMTP authentication is needed and DKIM signing still applies.
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 25

    # --- [paths] ----------------------------------------------------------
    db_path: str = "/var/lib/virtualmin-mail-mcp/state.db"
    audit_log: str = "/var/log/virtualmin-mail-mcp/audit.log"

    # --- [blocklist] --------------------------------------------------------
    #: Let the assistant put senders on the mailbox's SpamAssassin blocklist
    #: (needs the systemd units virtualmin-mail-mcp-blocklist.path/.service).
    blocklist_enabled: bool = True
    #: Requests from the service to the root helper (watched by the path unit).
    blocklist_queue_dir: str = "/var/lib/virtualmin-mail-mcp/blocklist-queue"
    #: Answers and the current lists, written back by the helper.
    blocklist_state_dir: str = "/var/lib/virtualmin-mail-mcp/blocklist"
    #: SpamAssassin per-user preferences, relative to the mailbox user's home directory.
    blocklist_user_prefs: str = ".spamassassin/user_prefs"
    #: Directive written into user_prefs. "blocklist_from" needs SpamAssassin 4;
    #: use "blacklist_from" for 3.4.
    blocklist_directive: str = "blocklist_from"
    #: The helper refuses to touch accounts with a lower UID (system users).
    blocklist_min_uid: int = 1000

    def master_password(self) -> str:
        """Read the Dovecot master password from its file on every use.

        Reading it lazily means a rotated password takes effect without a
        restart, and the secret does not sit in memory longer than needed.
        """
        return Path(self.imap_master_password_file).read_text(encoding="utf-8").strip()

    @property
    def issuer(self) -> str:
        """OAuth issuer identifier: the public URL without a trailing slash."""
        return self.public_url.rstrip("/")


# Maps TOML sections to Config fields. A list means "same name in both places";
# a dict maps the TOML key (left) to the Config field (right).
_SECTIONS: dict[str, list[str] | dict[str, str]] = {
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
    "blocklist": {"enabled": "blocklist_enabled", "queue_dir": "blocklist_queue_dir",
                  "state_dir": "blocklist_state_dir", "user_prefs": "blocklist_user_prefs",
                  "directive": "blocklist_directive", "min_uid": "blocklist_min_uid"},
}


def load_config(path: str | None = None) -> Config:
    """Load the config file and overlay it on the defaults.

    A missing file is not an error: the defaults are returned, which is handy
    for development. Unknown keys are ignored so that older versions can read
    newer config files.

    Raises:
        ValueError: if ``public_url`` is not HTTPS. OAuth over plain HTTP would
            expose tokens, so this is refused unless ``VMMCP_ALLOW_HTTP`` is set
            (only meant for local tests).
    """
    path = path or os.environ.get("VMMCP_CONFIG", DEFAULT_CONFIG)
    cfg = Config()
    p = Path(path)
    if not p.exists():
        return cfg

    data = tomllib.loads(p.read_text(encoding="utf-8"))
    for section, keys in _SECTIONS.items():
        values = data.get(section, {})
        mapping = {k: k for k in keys} if isinstance(keys, list) else keys
        for toml_key, attr in mapping.items():
            if toml_key in values:
                setattr(cfg, attr, values[toml_key])

    if cfg.blocklist_directive not in ("blocklist_from", "blacklist_from"):
        raise ValueError("blocklist.directive must be blocklist_from or blacklist_from")
    if cfg.blocklist_user_prefs.startswith("/") or ".." in Path(cfg.blocklist_user_prefs).parts:
        raise ValueError("blocklist.user_prefs must be a path inside the home directory")
    if not cfg.public_url.startswith("https://") and not os.environ.get("VMMCP_ALLOW_HTTP"):
        raise ValueError("public_url must use https://")
    return cfg
