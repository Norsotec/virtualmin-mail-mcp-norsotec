"""Admin CLI, used by root and by the Webmin module.

All commands accept --json for machine-readable output.
Credentials are printed exactly once (on enable/reset) and never stored in
clear text.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from . import audit
from .config import load_config
from .crypto import generate_password, hash_password, new_totp_secret, totp_uri
from .store import Store

SEND_MODES = ("off", "confirm", "direct")


def _out(args, data, text: str) -> None:
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=1))
    else:
        print(text)


def _new_credentials(store: Store, login: str, email: str, issuer_name: str) -> dict:
    pw, secret = generate_password(), new_totp_secret()
    store.upsert_mailbox(login, email, pw_hash=hash_password(pw), totp_secret=secret, totp_last=None)
    revoked = store.revoke_grants(login=login)
    return {"login": login, "email": email, "password": pw, "totp_secret": secret,
            "totp_uri": totp_uri(secret, email, issuer_name), "revoked_grants": revoked}


SERVICE_USER = os.environ.get("VMMCP_USER", "vmmcp")


def _drop_privileges() -> None:
    """Run as the service user so the database and log keep their ownership."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    import pwd
    try:
        pw = pwd.getpwnam(SERVICE_USER)
    except KeyError:
        return
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="vmmcp-admin")
    ap.add_argument("--config")
    ap.add_argument("--json", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list")
    p = sub.add_parser("enable"); p.add_argument("login"); p.add_argument("--email", required=True)
    p.add_argument("--send-mode", choices=SEND_MODES, default="off"); p.add_argument("--read-only", action="store_true")
    p = sub.add_parser("set"); p.add_argument("login")
    p.add_argument("--send-mode", choices=SEND_MODES); p.add_argument("--write", choices=("on", "off"))
    p.add_argument("--enabled", choices=("on", "off"))
    p = sub.add_parser("reset-credentials"); p.add_argument("login")
    p = sub.add_parser("remove"); p.add_argument("login")
    p = sub.add_parser("grants"); p.add_argument("login", nargs="?")
    p = sub.add_parser("revoke"); g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--grant"); g.add_argument("--login"); g.add_argument("--all", action="store_true")
    p = sub.add_parser("log"); p.add_argument("--lines", type=int, default=100)
    sub.add_parser("show-config")
    p = sub.add_parser("check"); p.add_argument("login", nargs="?")

    args = ap.parse_args(argv)
    _drop_privileges()
    cfg = load_config(args.config)
    audit.setup(cfg.audit_log)
    store = Store(cfg.db_path)
    issuer_name = f"Mail MCP ({cfg.public_url.split('//')[-1]})"

    if args.cmd == "list":
        rows = store.all("SELECT login, email, enabled, allow_write, send_mode, created, updated, "
                         "(pw_hash IS NOT NULL AND totp_secret IS NOT NULL) AS has_credentials FROM mailboxes ORDER BY email")
        for r in rows:
            r["active_grants"] = len(store.list_grants(r["login"]))
        _out(args, rows, "\n".join(f"{r['email']:40} {r['login']:25} enabled={r['enabled']} write={r['allow_write']} "
                                   f"send={r['send_mode']} grants={r['active_grants']}" for r in rows) or "(none)")
    elif args.cmd == "enable":
        existing = store.get_mailbox(args.login)
        store.upsert_mailbox(args.login, args.email.lower(), enabled=1, allow_write=0 if args.read_only else 1,
                             send_mode=args.send_mode)
        audit.event("ADMIN-ENABLE", account=args.login, send=args.send_mode)
        if existing and existing["pw_hash"]:
            _out(args, {"login": args.login, "credentials": "unchanged"}, "enabled (credentials unchanged)")
        else:
            c = _new_credentials(store, args.login, args.email.lower(), issuer_name)
            _out(args, c, f"enabled\nMCP password: {c['password']}\nTOTP secret:  {c['totp_secret']}\nTOTP URI:     {c['totp_uri']}\n"
                          "Store these now - they are not shown again.")
    elif args.cmd == "set":
        mb = store.get_mailbox(args.login)
        if not mb:
            print("unknown mailbox", file=sys.stderr); return 2
        f = {}
        if args.send_mode: f["send_mode"] = args.send_mode
        if args.write: f["allow_write"] = 1 if args.write == "on" else 0
        if args.enabled: f["enabled"] = 1 if args.enabled == "on" else 0
        store.upsert_mailbox(args.login, mb["email"], **f)
        if args.enabled == "off":
            store.revoke_grants(login=args.login)
        audit.event("ADMIN-SET", account=args.login, **{k: v for k, v in f.items()})
        _out(args, {"login": args.login, **f}, "ok")
    elif args.cmd == "reset-credentials":
        mb = store.get_mailbox(args.login)
        if not mb:
            print("unknown mailbox", file=sys.stderr); return 2
        c = _new_credentials(store, args.login, mb["email"], issuer_name)
        audit.event("ADMIN-RESET", account=args.login)
        _out(args, c, f"MCP password: {c['password']}\nTOTP secret:  {c['totp_secret']}\nTOTP URI:     {c['totp_uri']}\n"
                      f"Revoked {c['revoked_grants']} connection(s).")
    elif args.cmd == "remove":
        store.delete_mailbox(args.login)
        audit.event("ADMIN-REMOVE", account=args.login)
        _out(args, {"removed": args.login}, "removed")
    elif args.cmd == "grants":
        rows = store.list_grants(args.login)
        _out(args, rows, "\n".join(f"{r['id'][:12]}  {r['login']:25} {r['client_name'] or r['client_id']}  "
                                   f"last={time.strftime('%Y-%m-%d %H:%M', time.localtime(r['last_used']))} ip={r['last_ip']}"
                                   for r in rows) or "(none)")
    elif args.cmd == "revoke":
        if args.grant:
            matches = [g["id"] for g in store.list_grants() if g["id"].startswith(args.grant)]
            if len(matches) != 1:
                print("grant id not found or ambiguous", file=sys.stderr); return 2
            n = store.revoke_grants(gid=matches[0])
        elif args.login:
            n = store.revoke_grants(login=args.login)
        else:
            n = store.revoke_grants()
        audit.event("ADMIN-REVOKE", n=n)
        _out(args, {"revoked": n}, f"revoked {n}")
    elif args.cmd == "log":
        lines = audit.tail(cfg.audit_log, args.lines)
        _out(args, lines, "\n".join(lines))
    elif args.cmd == "show-config":
        d = {k: v for k, v in vars(cfg).items()}
        _out(args, d, "\n".join(f"{k} = {v}" for k, v in d.items()))
    elif args.cmd == "check":
        res = {"master_password_file": os.path.exists(cfg.imap_master_password_file)}
        if res["master_password_file"]:
            st = os.stat(cfg.imap_master_password_file)
            res["master_password_mode"] = oct(st.st_mode & 0o777)
            res["master_password_mode_ok"] = (st.st_mode & 0o037) == 0  # no group write, nothing for others
        if args.login:
            from .mail import MailError, open_mailbox
            try:
                with open_mailbox(cfg, args.login) as b:
                    res["imap_folders"] = len(b.list_folders())
                    res["imap_ok"] = True
            except (MailError, OSError) as ex:
                res["imap_ok"], res["imap_error"] = False, str(ex)
        _out(args, res, "\n".join(f"{k}: {v}" for k, v in res.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
