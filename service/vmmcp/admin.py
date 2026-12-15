"""``vmmcp-admin``: command-line administration.

Used directly by root and by the Webmin module (which always passes
``--json``). Run as root, it drops to the service user first, so files it
creates keep the right owner.

Credentials (MCP password and TOTP secret) are printed exactly once, by
``enable`` and ``reset-credentials``. Only their hashes are stored, so they
cannot be shown again later - lost credentials are simply reset.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import audit
from .config import Config, load_config
from .crypto import format_secret, generate_password, hash_password, new_totp_secret, totp_qr_svg, totp_uri
from .store import Store

SEND_MODES = ("off", "confirm", "direct")
SERVICE_USER = os.environ.get("VMMCP_USER", "vmmcp")


def _drop_privileges() -> None:
    """When started as root, continue as the service user (if it exists)."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import pwd
    try:
        pw = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return  # not installed yet (e.g. during development)
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


def _print(args: argparse.Namespace, data: object, text: str) -> None:
    """Print JSON for machines (--json) or a short text for humans."""
    print(json.dumps(data, ensure_ascii=False, indent=1) if args.json else text)


def _fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 2


def _new_credentials(store: Store, login: str, email: str, issuer_name: str) -> dict:
    """Create a new password + TOTP secret and end all existing connections."""
    password, secret = generate_password(), new_totp_secret()
    store.upsert_mailbox(login, email, pw_hash=hash_password(password), totp_secret=secret, totp_last=None)
    revoked = store.revoke_grants(login=login)
    uri = totp_uri(secret, email, issuer_name)
    return {"login": login, "email": email, "password": password, "totp_secret": secret,
            "totp_secret_grouped": format_secret(secret), "totp_uri": uri,
            "totp_qr_svg_base64": totp_qr_svg(uri), "revoked_grants": revoked}


def _credentials_text(c: dict) -> str:
    return (f"MCP password: {c['password']}\nTOTP secret:  {c['totp_secret_grouped']}\nTOTP URI:     {c['totp_uri']}\n"
            "Store these now - they are not shown again.")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vmmcp-admin", description="Manage Mail MCP mailbox access")
    ap.add_argument("--config", help="path to config.toml")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="mailboxes with AI access")

    p = sub.add_parser("enable", help="give a mailbox AI access and create credentials")
    p.add_argument("login", help="Dovecot login name")
    p.add_argument("--email", required=True, help="address used on the sign-in page")
    p.add_argument("--send-mode", choices=SEND_MODES, default="off")
    p.add_argument("--read-only", action="store_true", help="no flags, moves, trash or drafts")

    p = sub.add_parser("set", help="change settings of a mailbox")
    p.add_argument("login")
    p.add_argument("--send-mode", choices=SEND_MODES)
    p.add_argument("--write", choices=("on", "off"))
    p.add_argument("--enabled", choices=("on", "off"))

    p = sub.add_parser("reset-credentials", help="new password + TOTP secret, disconnects all clients")
    p.add_argument("login")

    p = sub.add_parser("remove", help="remove AI access (mail is not touched)")
    p.add_argument("login")

    p = sub.add_parser("grants", help="active AI connections")
    p.add_argument("login", nargs="?")

    p = sub.add_parser("revoke", help="disconnect AI clients")
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--grant", help="grant id (or unique prefix)")
    group.add_argument("--login", help="all connections of a mailbox")
    group.add_argument("--all", action="store_true", help="every connection on this server")

    p = sub.add_parser("log", help="show the audit log")
    p.add_argument("--lines", type=int, default=100)

    sub.add_parser("show-config", help="effective configuration (contains no secrets)")

    p = sub.add_parser("check", help="self-test: secret file permissions, IMAP login")
    p.add_argument("login", nargs="?")

    sub.add_parser("apply-blocklists",
                   help="(root, started by systemd) apply queued sender blocklist requests to user_prefs")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.cmd == "apply-blocklists":
        # Needs root to switch into the mailbox users. It never opens the
        # database or the log as root (that happens in child processes that
        # run as the service user), so no root-owned files appear in /var/lib.
        from .blocklist import apply_queue
        cfg = load_config(args.config)
        handled = apply_queue(cfg, SERVICE_USER)
        _print(args, {"handled": handled}, f"handled {handled} request(s)")
        return 0
    _drop_privileges()
    os.umask(0o077)  # database and log files: owner only, like the service (UMask=0077)
    cfg = load_config(args.config)
    audit.setup(cfg.audit_log)
    store = Store(cfg.db_path)
    # Name shown in the authenticator app, e.g. "Mail MCP (mcp.example.com)".
    issuer_name = f"Mail MCP ({cfg.public_url.split('//')[-1]})"
    return COMMANDS[args.cmd](args, cfg, store, issuer_name)


# --- commands -----------------------------------------------------------------------
# Each command takes (args, cfg, store, issuer_name) and returns an exit code.

def cmd_list(args, cfg, store, issuer_name) -> int:
    rows = store.all("SELECT login, email, enabled, allow_write, send_mode, created, updated, "
                     "(pw_hash IS NOT NULL AND totp_secret IS NOT NULL) AS has_credentials "
                     "FROM mailboxes ORDER BY email")
    for row in rows:
        row["active_grants"] = len(store.list_grants(row["login"]))
    text = "\n".join(f"{r['email']:40} {r['login']:25} enabled={r['enabled']} write={r['allow_write']} "
                     f"send={r['send_mode']} grants={r['active_grants']}" for r in rows)
    _print(args, rows, text or "(none)")
    return 0


def _system_user_exists(login: str) -> bool:
    """Virtualmin mail users are system users; check the login really exists."""
    try:
        import pwd
    except ImportError:  # not on Linux (development)
        return True
    try:
        pwd.getpwnam(login)
    except KeyError:
        return False
    return True


def cmd_enable(args, cfg, store, issuer_name) -> int:
    if not _system_user_exists(args.login):
        return _fail(f"no such mailbox user: {args.login}")
    existing = store.get_mailbox(args.login)
    email = args.email.lower()
    store.upsert_mailbox(args.login, email, enabled=1, allow_write=0 if args.read_only else 1,
                         send_mode=args.send_mode)
    audit.event("ADMIN-ENABLE", account=args.login, send=args.send_mode)
    if existing and existing["pw_hash"]:
        # Re-enabling keeps the owner's authenticator setup working.
        _print(args, {"login": args.login, "credentials": "unchanged"}, "enabled (credentials unchanged)")
    else:
        creds = _new_credentials(store, args.login, email, issuer_name)
        _print(args, creds, "enabled\n" + _credentials_text(creds))
    return 0


def cmd_set(args, cfg, store, issuer_name) -> int:
    mailbox = store.get_mailbox(args.login)
    if not mailbox:
        return _fail("unknown mailbox")
    changes = {}
    if args.send_mode:
        changes["send_mode"] = args.send_mode
    if args.write:
        changes["allow_write"] = 1 if args.write == "on" else 0
    if args.enabled:
        changes["enabled"] = 1 if args.enabled == "on" else 0
    store.upsert_mailbox(args.login, mailbox["email"], **changes)
    if args.enabled == "off":
        store.revoke_grants(login=args.login)  # disabling also disconnects
    audit.event("ADMIN-SET", account=args.login, **changes)
    _print(args, {"login": args.login, **changes}, "ok")
    return 0


def cmd_reset_credentials(args, cfg, store, issuer_name) -> int:
    mailbox = store.get_mailbox(args.login)
    if not mailbox:
        return _fail("unknown mailbox")
    creds = _new_credentials(store, args.login, mailbox["email"], issuer_name)
    audit.event("ADMIN-RESET", account=args.login)
    _print(args, creds, _credentials_text(creds) + f"\nDisconnected {creds['revoked_grants']} client(s).")
    return 0


def cmd_remove(args, cfg, store, issuer_name) -> int:
    store.delete_mailbox(args.login)
    audit.event("ADMIN-REMOVE", account=args.login)
    _print(args, {"removed": args.login}, "removed")
    return 0


def cmd_grants(args, cfg, store, issuer_name) -> int:
    rows = store.list_grants(args.login)

    def fmt(r: dict) -> str:
        last = time.strftime("%Y-%m-%d %H:%M", time.localtime(r["last_used"]))
        return f"{r['id'][:12]}  {r['login']:25} {r['client_name'] or r['client_id']}  last={last} ip={r['last_ip']}"

    _print(args, rows, "\n".join(fmt(r) for r in rows) or "(none)")
    return 0


def cmd_revoke(args, cfg, store, issuer_name) -> int:
    if args.grant:
        matches = [g["id"] for g in store.list_grants() if g["id"].startswith(args.grant)]
        if len(matches) != 1:
            return _fail("grant id not found or ambiguous")
        count = store.revoke_grants(gid=matches[0])
    elif args.login:
        count = store.revoke_grants(login=args.login)
    else:
        count = store.revoke_grants()
    audit.event("ADMIN-REVOKE", n=count)
    _print(args, {"revoked": count}, f"revoked {count}")
    return 0


def cmd_log(args, cfg, store, issuer_name) -> int:
    lines = audit.tail(cfg.audit_log, args.lines)
    _print(args, lines, "\n".join(lines))
    return 0


def cmd_show_config(args, cfg: Config, store, issuer_name) -> int:
    settings = dict(vars(cfg))  # only paths to secrets, never the secrets themselves
    _print(args, settings, "\n".join(f"{k} = {v}" for k, v in settings.items()))
    return 0


def cmd_check(args, cfg: Config, store, issuer_name) -> int:
    result: dict[str, object] = {"master_password_file": os.path.exists(cfg.imap_master_password_file)}
    if result["master_password_file"]:
        mode = os.stat(cfg.imap_master_password_file).st_mode & 0o777
        result["master_password_mode"] = oct(mode)
        # Allowed: owner rw, group r. Nothing for "others", no group write.
        result["master_password_mode_ok"] = (mode & 0o037) == 0
    if args.login:
        from .mail import MailError, open_mailbox
        try:
            with open_mailbox(cfg, args.login) as box:
                result["imap_folders"] = len(box.list_folders())
                result["imap_ok"] = True
        except (MailError, OSError) as ex:
            result["imap_ok"], result["imap_error"] = False, str(ex)
    _print(args, result, "\n".join(f"{k}: {v}" for k, v in result.items()))
    return 0


COMMANDS = {
    "list": cmd_list,
    "enable": cmd_enable,
    "set": cmd_set,
    "reset-credentials": cmd_reset_credentials,
    "remove": cmd_remove,
    "grants": cmd_grants,
    "revoke": cmd_revoke,
    "log": cmd_log,
    "show-config": cmd_show_config,
    "check": cmd_check,
}


if __name__ == "__main__":
    sys.exit(main())
