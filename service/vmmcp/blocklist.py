"""Sender blocklist: put senders on the mailbox owner's SpamAssassin blocklist.

Mail from a blocklisted sender still arrives, but SpamAssassin scores it as
spam (+100), so it ends up in the spam folder instead of the inbox.

The MCP service runs as the unprivileged, sandboxed user ``vmmcp`` and cannot
write into mailbox home directories (``ProtectHome=yes``). So the change is
split in two halves that only talk through files:

1. The service validates the request and drops a small JSON file into the
   queue directory (``blocklist_queue_dir``).
2. A systemd path unit notices the file and starts the oneshot unit
   ``virtualmin-mail-mcp-blocklist.service``, which runs
   ``vmmcp-admin apply-blocklists`` as root. Root itself only switches
   users: requests are read *as vmmcp*, and ``user_prefs`` is edited *as the
   mailbox user*, so a crafted request or a symlink in a home directory
   cannot make root write anywhere.
3. The result (all entries of the mailbox's blocklist) is written back into
   ``blocklist_state_dir``, where the service picks it up.

Only ``blocklist_from`` entries are ever touched. Entries added through this
service live in a marked block at the end of ``user_prefs``; entries the
admin wrote by hand are listed and can be removed, but are otherwise left
exactly as they are. A copy of the previous file is kept as
``user_prefs.bak-vmmcp``.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from pathlib import Path

from .config import Config

BEGIN = "# BEGIN virtualmin-mail-mcp (entries added by the AI assistant)"
END = "# END virtualmin-mail-mcp"
DIRECTIVES = ("blocklist_from", "blacklist_from")  # the old name still works in SpamAssassin 4

# Blocking a whole domain of these providers would hide mail from millions of
# people. Block the single address instead.
SHARED_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
    "yahoo.de", "icloud.com", "me.com", "aol.com", "gmx.at", "gmx.de", "gmx.net", "gmx.ch", "web.de",
    "t-online.de", "aon.at", "a1.net", "chello.at", "proton.me", "protonmail.com", "mail.com",
    "yandex.com", "freenet.de", "posteo.de", "mailbox.org", "zoho.com",
}

MAX_ENTRIES = 1000
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_LOCAL = re.compile(r"^[a-z0-9!#$%&'+/=?^_`{|}~.-]{1,64}$")
_PATTERN = re.compile(r"^(\*|[a-z0-9!#$%&'+/=?^_`{|}~.-]{1,64})@(\*\.)?[a-z0-9.-]{1,253}$")
LOGIN = re.compile(r"^[A-Za-z0-9._@+-]{1,128}$")


class BlocklistError(Exception):
    """A request that cannot be accepted (message is shown to the model)."""


# --- validation (service side) --------------------------------------------------

def _domain(value: str) -> str:
    value = value.strip().strip(".").lower()
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as ex:
        raise BlocklistError(f"Invalid domain {value!r}") from ex
    labels = value.split(".")
    if len(labels) < 2 or not all(_LABEL.match(label) for label in labels) or len(value) > 253:
        raise BlocklistError(f"Invalid domain {value!r}")
    return value


def patterns_for(sender: str, whole_domain: bool, own_email: str) -> list[str]:
    """Turn what the model passed into SpamAssassin patterns.

    Accepted input: ``user@example.com``, ``Name <user@example.com>``,
    ``example.com``, ``@example.com`` or ``*@example.com``. A domain (or
    ``whole_domain=True``) blocks the domain and all its sub-domains.

    Raises:
        BlocklistError: invalid input, the mailbox's own domain, or a whole
            freemail domain.
    """
    raw = (sender or "").strip()
    m = re.search(r"<([^<>]+)>", raw)
    if m:
        raw = m.group(1).strip()
    raw = raw.lower()
    own_domain = own_email.rsplit("@", 1)[-1].lower()
    if raw.startswith("*@"):
        raw = raw[1:]
    if "@" in raw and not raw.startswith("@"):
        local, domain = raw.rsplit("@", 1)
        domain = _domain(domain)
        if not _LOCAL.match(local):
            raise BlocklistError(f"Invalid address {sender!r}")
        address = f"{local}@{domain}"
        if address == own_email.lower():
            raise BlocklistError("The mailbox's own address cannot be blocked")
        if not whole_domain:
            if domain == own_domain:
                raise BlocklistError("Addresses of the mailbox's own domain cannot be blocked")
            return [address]
    else:
        domain = _domain(raw.lstrip("@"))
    if domain == own_domain or own_domain.endswith("." + domain):
        raise BlocklistError("The mailbox's own domain cannot be blocked")
    if domain in SHARED_DOMAINS:
        raise BlocklistError(f"{domain} is a public mail provider; block the single address instead")
    return [f"*@{domain}", f"*@*.{domain}"]


# --- queue (service side) ---------------------------------------------------------

class Queue:
    """Hand requests to the root helper and wait for its answer."""

    def __init__(self, cfg: Config):
        self.queue = Path(cfg.blocklist_queue_dir)
        self.state = Path(cfg.blocklist_state_dir)

    def submit(self, login: str, op: str, patterns: list[str]) -> str:
        """Queue one request. The file appears atomically (written aside, then renamed)."""
        request_id = uuid.uuid4().hex
        self.state.mkdir(mode=0o700, exist_ok=True)
        tmp = self.state / f".{request_id}.tmp"
        tmp.write_text(json.dumps({"id": request_id, "login": login, "op": op, "patterns": patterns,
                                   "time": int(time.time())}), encoding="utf-8")
        os.replace(tmp, self.queue / f"{request_id}.json")
        return request_id

    def wait(self, request_id: str, timeout: float = 15.0) -> dict | None:
        """The helper's answer to a request, or ``None`` if it did not come in time."""
        result = self.state / f"result-{request_id}.json"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if result.exists():
                try:
                    data = json.loads(result.read_text(encoding="utf-8"))
                except (OSError, ValueError):
                    data = None
                if data is not None:
                    result.unlink(missing_ok=True)
                    return data
            time.sleep(0.25)
        return None

    def cached(self, login: str) -> dict | None:
        """Last known blocklist of a mailbox (written by the helper after every run)."""
        path = self.state / f"list-{login}.json"
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None


# --- editing user_prefs (runs as the mailbox user) -------------------------------

def _tokens(line: str) -> tuple[str, list[str]] | None:
    """``blocklist_from a b`` -> ("blocklist_from", ["a", "b"]); other lines -> None."""
    parts = line.split()
    if len(parts) >= 2 and parts[0].lower() in DIRECTIVES:
        return parts[0], parts[1:]
    return None


def edit_user_prefs(path: Path, add: list[str], remove: list[str], directive: str = "blocklist_from") -> dict:
    """Apply additions and removals to a SpamAssassin ``user_prefs`` file.

    Returns all blocklist entries afterwards, each marked as ``assistant``
    (inside our block) or ``manual`` (anywhere else in the file).
    """
    add = [p for p in add if _PATTERN.match(p)]
    remove_set = {p.lower() for p in remove if _PATTERN.match(p)}
    try:
        original = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        original = ""
    lines = original.splitlines()

    # Split into: lines before our block, our entries, lines after our block.
    outside: list[str] = []
    managed: list[str] = []
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped == BEGIN:
            inside = True
            continue
        if stripped == END:
            inside = False
            continue
        if inside:
            tok = _tokens(line)
            if tok:
                managed += tok[1]
        else:
            outside.append(line)

    # Removals: from our block and from hand-written lines alike.
    managed = [p for p in managed if p.lower() not in remove_set]
    kept_outside: list[str] = []
    for line in outside:
        tok = _tokens(line)
        if tok and remove_set & {t.lower() for t in tok[1]}:
            rest = [t for t in tok[1] if t.lower() not in remove_set]
            if rest:
                kept_outside.append(f"{tok[0]} {' '.join(rest)}")
            continue
        kept_outside.append(line)

    manual = [t for line in kept_outside if (tok := _tokens(line)) for t in tok[1]]
    known = {p.lower() for p in manual + managed}
    for pattern in add:
        if pattern.lower() not in known:
            managed.append(pattern)
            known.add(pattern.lower())
    if len(known) > MAX_ENTRIES:
        raise BlocklistError(f"Blocklist would have more than {MAX_ENTRIES} entries")

    while kept_outside and not kept_outside[-1].strip():
        kept_outside.pop()
    new_lines = list(kept_outside)
    if managed:
        new_lines += ["", BEGIN, *(f"{directive} {p}" for p in managed), END]
    content = "\n".join(new_lines) + ("\n" if new_lines else "")

    changed = content != original
    if changed:
        path.parent.mkdir(mode=0o700, exist_ok=True)
        mode = path.stat().st_mode & 0o777 if path.exists() else 0o644
        if original:
            backup = path.with_name(path.name + ".bak-vmmcp")
            backup.write_text(original, encoding="utf-8")
        tmp = path.with_name(f".{path.name}.vmmcp-tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp, path)

    entries = [{"pattern": p, "source": "manual"} for p in manual]
    entries += [{"pattern": p, "source": "assistant"} for p in managed]
    return {"entries": entries, "changed": changed}


# --- the root helper ------------------------------------------------------------------

def run_as(uid: int, gid: int, func, *args):
    """Run ``func(*args)`` in a child process that has fully become ``uid``/``gid``.

    The result travels back as JSON over a pipe. Exceptions in the child come
    back as ``{"error": "..."}``.
    """
    read_fd, write_fd = os.pipe()
    pid = os.fork()
    if pid == 0:  # child
        os.close(read_fd)
        try:
            os.setgroups([])
            os.setgid(gid)
            os.setuid(uid)
            result = {"ok": func(*args)}
        except Exception as ex:  # noqa: BLE001 - everything goes back to the parent
            result = {"error": f"{type(ex).__name__}: {ex}"}
        with os.fdopen(write_fd, "w", encoding="utf-8") as fh:
            json.dump(result, fh)
        os._exit(0)
    os.close(write_fd)
    with os.fdopen(read_fd, encoding="utf-8") as fh:
        raw = fh.read()
    os.waitpid(pid, 0)
    try:
        result = json.loads(raw)
    except ValueError:
        return None, "helper process failed"
    return result.get("ok"), result.get("error")


def _take_requests(cfg: Config) -> list[dict]:
    """(as vmmcp) Read and remove all queued requests; keep only valid ones of enabled mailboxes."""
    from .store import Store
    store = Store(cfg.db_path)
    out = []
    queue = Path(cfg.blocklist_queue_dir)
    for path in sorted(queue.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = None
        path.unlink(missing_ok=True)
        if not isinstance(data, dict) or not re.fullmatch(r"[0-9a-f]{32}", str(data.get("id", ""))):
            continue
        login = str(data.get("login", ""))
        mailbox = store.get_mailbox(login)
        request = {"id": data["id"], "login": login, "op": data.get("op"),
                   "patterns": [p for p in data.get("patterns") or [] if isinstance(p, str) and _PATTERN.match(p)]}
        if not LOGIN.match(login) or not mailbox or not mailbox["enabled"]:
            request["error"] = "mailbox not enabled"
        elif request["op"] in ("add", "remove") and not mailbox["allow_write"]:
            request["error"] = "write access is disabled for this mailbox"
        elif request["op"] not in ("add", "remove", "list"):
            request["error"] = "unknown operation"
        out.append(request)
    return out


def _write_results(cfg: Config, results: list[dict], lists: dict[str, dict]) -> None:
    """(as vmmcp) Store answers and the latest list per mailbox for the service."""
    state = Path(cfg.blocklist_state_dir)
    state.mkdir(mode=0o700, exist_ok=True)
    for name, data in [(f"result-{r['id']}.json", r) for r in results] + \
                      [(f"list-{login}.json", data) for login, data in lists.items()]:
        tmp = state / f".{name}.tmp"
        tmp.write_text(json.dumps(data), encoding="utf-8")
        os.replace(tmp, state / name)


def apply_queue(cfg: Config, service_user: str) -> int:
    """(as root) Process every queued request. Returns the number of requests handled."""
    import pwd
    svc = pwd.getpwnam(service_user)
    requests, error = run_as(svc.pw_uid, svc.pw_gid, _take_requests, cfg)
    if error:
        raise RuntimeError(error)
    results, lists = [], {}
    for login in dict.fromkeys(r["login"] for r in requests):
        mine = [r for r in requests if r["login"] == login]
        valid = [r for r in mine if "error" not in r]
        outcome, error = None, None
        if valid:
            try:
                user = pwd.getpwnam(login)
            except KeyError:
                user, error = None, "no such system user"
            if user and user.pw_uid < cfg.blocklist_min_uid:
                error = "refusing to edit files of a system account"
            if user and not error:
                prefs = Path(user.pw_dir) / cfg.blocklist_user_prefs
                add = [p for r in valid if r["op"] == "add" for p in r["patterns"]]
                remove = [p for r in valid if r["op"] == "remove" for p in r["patterns"]]
                outcome, error = run_as(user.pw_uid, user.pw_gid, edit_user_prefs, prefs, add, remove,
                                        cfg.blocklist_directive)
        for r in mine:
            if "error" in r:
                results.append({"id": r["id"], "status": "error", "error": r["error"]})
            elif error:
                results.append({"id": r["id"], "status": "error", "error": error})
            else:
                results.append({"id": r["id"], "status": "ok", **outcome})
        if outcome is not None:
            lists[login] = {"updated": int(time.time()), "entries": outcome["entries"]}
    if results:
        _, error = run_as(svc.pw_uid, svc.pw_gid, _write_results, cfg, results, lists)
        if error:
            raise RuntimeError(error)
    return len(results)
