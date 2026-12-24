"""
mcp_servers/common.py

Shared utilities for Chiron MCP servers:
  exec_in_toolchain() — run a command via the Kali sidecar exec API, or
                        locally on this host if TOOLCHAIN_EXEC_MODE(_<BIN>)
                        selects "local". Every call is rate-limited and
                        logged to a shared audit trail -- see
                        _check_rate_limit()/_log_invocation() below and
                        mcp_servers/audit_server.py for the read side.
  mcp_error()         — standardized [error:code] message format
  validate_ip()       — validates IP address, CIDR range, or hostname
  validate_url()      — validates http/https URL
  validate_domain()   — validates domain name / hostname
"""

import ipaddress
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import threading
import time
import uuid
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import requests

logger = logging.getLogger(__name__)

_TOOLCHAIN_API = os.environ.get("ODYSSEUS_TOOLCHAIN_API", "http://odysseus-toolchain:8088")
_EXEC_TOKEN = os.environ.get("EXEC_API_TOKEN", "")
_EXEC_MODE_DEFAULT = os.environ.get("TOOLCHAIN_EXEC_MODE", "container")
_warned_local_binaries: set[str] = set()

# ── Audit trail + rate limiting ──────────────────────────────────────────
#
# Findings persistence (findings_server.py) already covers *results*; this
# covers *actions* -- what actually ran, against what, when, and how it
# turned out. One shared SQLite file (WAL mode, same pattern every other
# fork-added store already uses) rather than an in-memory counter, for two
# reasons: it survives a server restart, and -- more importantly -- every
# MCP server is its own subprocess, so an in-memory limiter would only ever
# throttle calls from *that one* server. Querying "how many `nmap` calls
# landed here in the last N seconds" against a shared file gives a true
# cross-process limit for free, using the audit log as its own source of
# truth instead of a second counter that could drift from it.
_DATA_DIR = Path(os.environ.get("ODYSSEUS_DATA_DIR", "./data"))
_AUDIT_DB_PATH = _DATA_DIR / "audit.db"
_audit_db_initialized = False

# 0 (or unset) disables rate limiting entirely -- useful for local dev/tests
# and for anyone who's decided the audit log's visibility is enough on its
# own. TOOLCHAIN_RATE_LIMIT_<BINARY> overrides the global limit for one
# binary, same override shape as TOOLCHAIN_EXEC_MODE_<BINARY>.
_RATE_LIMIT_WINDOW_S = int(os.environ.get("TOOLCHAIN_RATE_LIMIT_WINDOW", "60") or 0)
_RATE_LIMIT_DEFAULT = int(os.environ.get("TOOLCHAIN_RATE_LIMIT", "20") or 0)

# Args can carry large payloads (a YARA rule body, a Sigma rule, an nmap
# script arg list) -- cap what's persisted per call so the audit log can't
# become the largest file in the data dir.
_MAX_LOGGED_ARG_LEN = 2000

# Full, unredacted stdout+stderr for every toolchain call, one file per
# invocation -- kept out of the audit DB row itself (unlike the existing
# capped `detail` field below, which only ever holds an error message and
# only up to 500 chars) because real tool output can run well past what
# belongs in a SQLite TEXT column read on every dashboard page load. This
# is what routes/export_routes.py actually reads back for a "raw logs"
# export; audit_server.py's own list/search views never touch it.
_RAW_LOGS_DIR = _DATA_DIR / "audit_logs"
_MAX_RAW_LOG_BYTES = 2 * 1024 * 1024  # 2MB/call -- generous, bounded against a pathological dump


def _write_raw_log(binary: str, text: str) -> str | None:
    """Persist one call's full output to its own file, encrypted at rest
    (same secret_storage key/`enc:` convention as every other secret in
    this app -- deferred import, matching every other mcp_servers/*.py
    caller of secret_storage, since this module has no sys.path bootstrap
    of its own and relies on whichever server script imported it first
    having already inserted the repo root). Returns a path relative to
    _DATA_DIR to store on the audit row, or None on any failure --
    best-effort, same swallow-and-log discipline as _log_invocation()
    itself: a logging bug must never break an actual scan."""
    if not text:
        return None
    try:
        from src.secret_storage import encrypt
        _RAW_LOGS_DIR.mkdir(parents=True, exist_ok=True)
        name = f"{int(time.time() * 1000)}_{binary}_{uuid.uuid4().hex[:8]}.log"
        (_RAW_LOGS_DIR / name).write_text(encrypt(text[:_MAX_RAW_LOG_BYTES]), encoding="utf-8")
        return f"audit_logs/{name}"
    except Exception as exc:  # noqa: BLE001
        # Exception TYPE only, never exc_info/str(exc) -- this try block's
        # only failing operation is encrypting `text`, which is real tool
        # output and can itself contain secrets (a gitleaks finding IS a
        # credential). A library's own exception message occasionally
        # echoes back the value it choked on; logging only the class name
        # gives enough operator signal ("what kind of error") without ever
        # risking that in this specific, secret-adjacent path (CodeQL
        # py/clear-text-logging-sensitive-data).
        logger.warning("Failed to write raw log file for %r: %s", binary, type(exc).__name__)
        return None


def _read_raw_log(rel_path: str) -> str:
    """Read back a raw log file written by _write_raw_log(), decrypting
    it. Plaintext (pre-encryption) files read fine too --
    secret_storage.decrypt() passes through anything not `enc:`-prefixed
    unchanged, so a file written before this encryption was added is
    still readable rather than raising. Raises the same OSError a plain
    .read_text() would on a missing/unreadable file -- callers (e.g.
    routes/export_routes.py's _add_raw_logs) already handle that."""
    from src.secret_storage import decrypt
    raw = (_DATA_DIR / rel_path).read_text(encoding="utf-8", errors="replace")
    return decrypt(raw)


_audit_db_init_lock = threading.Lock()


def _new_audit_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_AUDIT_DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _get_audit_db() -> sqlite3.Connection:
    global _audit_db_initialized
    _AUDIT_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    if not _audit_db_initialized:
        # Guards the check-and-set above -- without it, several threads
        # hitting _get_audit_db() concurrently on a brand-new audit.db can
        # all see _audit_db_initialized == False and each run the
        # CREATE TABLE/ALTER TABLE block itself; CREATE TABLE IF NOT
        # EXISTS tolerates that, but ALTER TABLE ADD COLUMN does not
        # ("duplicate column name") once a second migration joined the
        # first. The connection used for schema setup is also opened
        # *inside* the lock, after the double-checked flag, not before it
        # like every other caller's connection -- opening every thread's
        # connection unconditionally up front left several already-open
        # (idle) connections coexisting with the one running ALTER TABLE,
        # and SQLite's schema lock requirements for DDL turned that into a
        # real, reproducible "database is locked" even with the lock above
        # already preventing the duplicate-column race (audit_server.py's
        # own duplicate of this same pattern hit both failure modes in
        # test_concurrent_first_access_does_not_deadlock).
        with _audit_db_init_lock:
            if not _audit_db_initialized:
                conn = _new_audit_connection()
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS tool_invocations (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            ts REAL NOT NULL,
                            binary TEXT NOT NULL,
                            args TEXT NOT NULL,
                            mode TEXT NOT NULL,
                            duration_ms INTEGER,
                            outcome TEXT NOT NULL,
                            detail TEXT DEFAULT '',
                            engagement_id TEXT
                        );
                    """)
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_invocations_binary_ts ON tool_invocations(binary, ts);")
                    # Migrate in engagement_id for a pre-existing audit.db (added
                    # alongside check_scope() -- see below) -- CREATE TABLE IF NOT
                    # EXISTS above is a no-op against an already-existing table.
                    cols = [r[1] for r in conn.execute("PRAGMA table_info(tool_invocations)").fetchall()]
                    if "engagement_id" not in cols:
                        conn.execute("ALTER TABLE tool_invocations ADD COLUMN engagement_id TEXT")
                    if "raw_log_path" not in cols:
                        conn.execute("ALTER TABLE tool_invocations ADD COLUMN raw_log_path TEXT")
                    if "row_hash" not in cols:
                        conn.execute("ALTER TABLE tool_invocations ADD COLUMN row_hash TEXT")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_invocations_engagement ON tool_invocations(engagement_id);")
                _audit_db_initialized = True
                return conn
    return _new_audit_connection()


# Fixed value chained into the very first row's hash (there's no real
# predecessor to reference) -- distinct from "" so a from-scratch DB and a
# corrupted/blanked-out prev_hash aren't indistinguishable to
# audit_verify (see audit_server.py).
_CHAIN_GENESIS = "GENESIS"


def _compute_row_hash(
    prev_hash: str, ts: float, binary: str, args_json: str, mode: str,
    duration_ms: int | None, outcome: str, detail: str,
    engagement_id: str | None, raw_log_path: str | None,
) -> str:
    """Tamper-evidence for the audit trail: each row's hash folds in the
    previous row's hash (by insertion order) plus every column of this
    row, keyed by the same app-wide secret secret_storage.py's Fernet key
    also uses (hmac_hex -- see that function's own docstring for why HMAC,
    not Fernet, is the right primitive here: a value that needs to be
    verified by recomputation, never decrypted back). Editing or deleting
    any row breaks every hash from that point forward, and recomputing a
    replacement chain requires the same key an attacker with only
    filesystem access to audit.db does not have -- see audit_server.py's
    audit_verify tool for the read side that actually checks this."""
    from src.secret_storage import hmac_hex
    canonical = json.dumps([
        prev_hash, ts, binary, args_json, mode, duration_ms, outcome,
        detail, engagement_id, raw_log_path,
    ])
    return hmac_hex(canonical)


def _seal(text: str) -> str:
    """Encrypt one audit column (secret_storage's `enc:` convention). Command
    arguments and details can carry secrets, so if encryption fails the value
    is left out rather than stored in clear; the row itself is still written,
    so the audit trail keeps every call."""
    if not text:
        return text
    try:
        from src.secret_storage import encrypt
        return encrypt(text)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Audit column left out, encryption unavailable: %s", type(exc).__name__)
        return "[left out: encryption unavailable]"


def _unseal(value: str | None) -> str | None:
    """Read back a column written by _seal(). Rows from before encryption are
    plain text and pass through (secret_storage.decrypt does that)."""
    if not value:
        return value
    try:
        from src.secret_storage import decrypt
        return decrypt(value)
    except Exception:  # noqa: BLE001
        return value


def _log_invocation(
    binary: str,
    args: list[str],
    mode: str,
    duration_ms: int | None,
    outcome: str,
    detail: str = "",
    engagement_id: str | None = None,
    raw_log_path: str | None = None,
) -> None:
    """Best-effort audit write -- a logging bug must never break an actual
    scan, so any failure here is swallowed (and reported to the module
    logger, not raised)."""
    try:
        # Encrypted at rest like the raw logs; row_hash below covers the stored
        # (encrypted) values, so _verify_chain() checks exactly what is on disk.
        args_json = _seal(json.dumps(args)[:_MAX_LOGGED_ARG_LEN])
        ts = time.time()
        detail = _seal(detail[:500])
        conn = _get_audit_db()
        try:
            # SELECT (previous row's hash) + INSERT wrapped in one
            # transaction (`with conn:`) so concurrent writers -- every
            # MCP server is its own subprocess, several can log at once --
            # can't interleave a read and a write into two rows that both
            # chain from the same predecessor. SQLite serializes writers
            # even under WAL, so this blocks/retries rather than racing.
            with conn:
                prev = conn.execute(
                    "SELECT row_hash FROM tool_invocations ORDER BY id DESC LIMIT 1"
                ).fetchone()
                prev_hash = (prev["row_hash"] if prev else None) or _CHAIN_GENESIS
                row_hash = _compute_row_hash(
                    prev_hash, ts, binary, args_json, mode, duration_ms,
                    outcome, detail, engagement_id, raw_log_path,
                )
                conn.execute(
                    "INSERT INTO tool_invocations (ts, binary, args, mode, duration_ms, outcome, detail, engagement_id, raw_log_path, row_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (ts, binary, args_json, mode, duration_ms, outcome, detail, engagement_id, raw_log_path, row_hash),
                )
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        # Exception TYPE only, not exc_info/str(exc) -- `args`/`detail`
        # being persisted here can carry secrets (a tool's command-line
        # arguments, or an error message quoting them); see
        # _write_raw_log's own comment for why exc_info is avoided
        # specifically in these secret-adjacent paths (CodeQL
        # py/clear-text-logging-sensitive-data).
        logger.warning("Failed to write audit log entry for %r: %s", binary, type(exc).__name__)


def _rate_limit_for(binary: str) -> int:
    """Resolve the per-window invocation limit for one binary: a
    TOOLCHAIN_RATE_LIMIT_<BINARY> override wins, falling back to the global
    TOOLCHAIN_RATE_LIMIT (default 20/window). 0 disables the check."""
    per_tool = os.environ.get(f"TOOLCHAIN_RATE_LIMIT_{binary.upper()}")
    if per_tool is not None and per_tool != "":
        try:
            return int(per_tool)
        except ValueError:
            pass
    return _RATE_LIMIT_DEFAULT


def _check_rate_limit(binary: str) -> str | None:
    """Return None if under the limit, or an mcp_error string if not.
    Best-effort: a query failure here fails OPEN (never blocks a real scan
    over an audit-log hiccup) rather than closed."""
    if _RATE_LIMIT_WINDOW_S <= 0:
        return None
    limit = _rate_limit_for(binary)
    if limit <= 0:
        return None
    try:
        conn = _get_audit_db()
        try:
            since = time.time() - _RATE_LIMIT_WINDOW_S
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM tool_invocations WHERE binary=? AND ts>? AND outcome!='rate_limited'",
                (binary, since),
            ).fetchone()
            count = row["n"] if row else 0
        finally:
            conn.close()
    except Exception as exc:  # noqa: BLE001
        # Exception TYPE only, not exc_info/str(exc) -- same rationale as
        # _write_raw_log/_log_invocation just above: this touches the same
        # audit DB those secret-adjacent writes go through (CodeQL
        # py/clear-text-logging-sensitive-data), so the same discipline
        # applies here too even though this specific query only reads a
        # COUNT.
        logger.warning("Rate-limit check failed for %r -- failing open: %s", binary, type(exc).__name__)
        return None
    if count >= limit:
        return mcp_error(
            "rate_limited",
            f"{binary!r} has run {count} times in the last {_RATE_LIMIT_WINDOW_S}s "
            f"(limit {limit}) — wait before retrying, or raise TOOLCHAIN_RATE_LIMIT"
            f"_{binary.upper()}/TOOLCHAIN_RATE_LIMIT.",
        )
    return None


def _resolve_exec_mode(binary: str) -> str:
    """Resolve "local" or "container" for a binary: per-tool env var wins,
    falling back to the global TOOLCHAIN_EXEC_MODE (default: container)."""
    per_tool = os.environ.get(f"TOOLCHAIN_EXEC_MODE_{binary.upper()}")
    mode = (per_tool or _EXEC_MODE_DEFAULT or "container").strip().lower()
    return "local" if mode == "local" else "container"


def _exec_local(cmd: list[str], timeout: int, stdin: str | None) -> str:
    """Execute a command directly on this host and return combined stdout+stderr."""
    binary = cmd[0] if cmd else ""
    if not shutil.which(binary):
        return mcp_error(
            "not_installed",
            f"{binary!r} not found on PATH — install it locally or unset "
            f"TOOLCHAIN_EXEC_MODE_{binary.upper()} to use the toolchain container",
        )
    if binary not in _warned_local_binaries:
        _warned_local_binaries.add(binary)
        logger.warning(
            "TOOLCHAIN_EXEC_MODE=local for %r: running unsandboxed on this host, "
            "outside the toolchain sidecar's capability restrictions",
            binary,
        )
    try:
        result = subprocess.run(  # nosec B603 — args are built by the calling MCP tool, not raw user input
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            input=stdin,
            check=False,
        )
        out = result.stdout + (f"\n[stderr]\n{result.stderr}" if result.stderr else "")
        return out.strip() or "(no output)"
    except subprocess.TimeoutExpired:
        return mcp_error("timeout", f"Command exceeded {timeout}s")
    except Exception as exc:  # noqa: BLE001
        return mcp_error("exec", str(exc))


def _exec_container(cmd: list[str], timeout: int, stdin: str | None) -> str:
    """Execute a command in the Kali sidecar and return combined stdout+stderr."""
    headers = {"Authorization": f"Bearer {_EXEC_TOKEN}"} if _EXEC_TOKEN else {}
    try:
        resp = requests.post(  # nosec B113 — timeout is passed as kwarg on the next line
            f"{_TOOLCHAIN_API}/exec",
            json={"args": cmd, "timeout": timeout, "stdin": stdin},
            headers=headers,
            timeout=timeout + 5,
        )
        resp.raise_for_status()
        data = resp.json()
        stdout = data.get("stdout") or ""
        stderr = data.get("stderr") or ""
        out = stdout + (f"\n[stderr]\n{stderr}" if stderr else "")
        return out.strip() or "(no output)"
    except requests.exceptions.Timeout:
        return mcp_error("timeout", f"Command exceeded {timeout}s")
    except Exception as exc:  # noqa: BLE001
        return mcp_error("network", str(exc))


def exec_in_toolchain(
    cmd: list[str],
    timeout: int = 300,
    stdin: str | None = None,
    engagement_id: str | None = None,
) -> str:
    """Execute a command in the Kali sidecar, or locally if TOOLCHAIN_EXEC_MODE
    (globally or per-binary via TOOLCHAIN_EXEC_MODE_<BINARY>) selects "local".

    Every call is rate-limited (TOOLCHAIN_RATE_LIMIT / TOOLCHAIN_RATE_LIMIT_
    <BINARY>, see _check_rate_limit) and logged to the shared audit trail
    (mcp_servers/audit_server.py reads it back) -- this is the one chokepoint
    every red-team MCP server's tool calls pass through, so it's the one
    place to add both without touching 15+ individual server modules.
    `engagement_id`, if given, is tagged onto the audit row only (scope
    *enforcement* happens earlier, via check_scope() -- see below) so every
    invocation, not just the ones that hit a scope check, can be filtered
    by project in the Audit Log."""
    if not cmd:
        return mcp_error("invalid_command", "No command given")
    binary = cmd[0]

    if err := _check_rate_limit(binary):
        _log_invocation(binary, cmd, "n/a", None, "rate_limited", engagement_id=engagement_id)
        return err

    mode = _resolve_exec_mode(binary)
    started = time.monotonic()
    result = _exec_local(cmd, timeout, stdin) if mode == "local" else _exec_container(cmd, timeout, stdin)
    duration_ms = int((time.monotonic() - started) * 1000)

    if result.startswith("[error:timeout]"):
        outcome, detail = "timeout", result
    elif result.startswith("[error:"):
        outcome, detail = "error", result
    else:
        outcome, detail = "ok", ""
    raw_log_path = _write_raw_log(binary, result)
    _log_invocation(binary, cmd, mode, duration_ms, outcome, detail, engagement_id=engagement_id, raw_log_path=raw_log_path)

    return result


def mcp_error(code: str, message: str) -> str:
    """Return a standardized MCP tool error string."""
    return f"[error:{code}] {message}"


# ── Engagement scope enforcement ─────────────────────────────────────────
#
# engagement_server.py already stores a scope/out_of_scope declaration per
# engagement (the fork's "Project" concept); this is what actually enforces
# it against a real tool call. Same duplicate-read-access pattern as every
# other cross-server read in this fork (e.g. sigma_server.py duplicating
# findings_server.py's OpenSearch connection) -- MCP servers never import
# each other, so this reads engagement_server's SQLite file directly rather
# than calling into it.

_ENGAGEMENT_DB_PATH = _DATA_DIR / "engagements.db"


def _get_engagement_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(_ENGAGEMENT_DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _target_matches(value: str, patterns: list[str]) -> bool:
    """True if `value` matches any of `patterns`, via exact string match,
    CIDR/IP containment (either side may be a bare IP or a CIDR range), or
    domain/subdomain suffix match (e.g. "api.example.com" matches a
    declared "example.com").

    `value` may also be a full URL (e.g. a web_vuln_server target like
    "http://host:8000/path") rather than a bare host/IP -- in that case the
    URL's own hostname is also tried against every pattern, so scope
    declared as a bare hostname still matches a URL-shaped target instead
    of only ever matching the literal scheme+host+port+path string."""
    value = (value or "").strip().lower().rstrip(".")
    if not value:
        return False
    candidates = [value]
    if "://" in value:
        try:
            hostname = urlparse(value).hostname
        except ValueError:
            hostname = None
        if hostname and hostname not in candidates:
            candidates.append(hostname)
    for raw in patterns:
        pattern = (raw or "").strip().lower().rstrip(".")
        if not pattern:
            continue
        for candidate in candidates:
            if candidate == pattern:
                return True
            try:
                value_net = ipaddress.ip_network(candidate, strict=False)
                pattern_net = ipaddress.ip_network(pattern, strict=False)
                if value_net.version == pattern_net.version and value_net.subnet_of(pattern_net):
                    return True
            except ValueError:
                pass  # not both IP/CIDR -- fall through to domain-suffix check
            if candidate.endswith("." + pattern):
                return True
    return False


_AUTHORIZED_HOURS_RE = re.compile(r"^(\d{1,2}):(\d{2})-(\d{1,2}):(\d{2})$")


def _check_temporal_window(authorized_hours: str, blackout_dates_json: str) -> tuple[bool, str]:
    """Independent second check alongside target scope: is *now* inside
    the engagement's authorized testing window? Both fields are optional
    (Phase I of the engagement-scope-enforcement plan, extracted from an
    uploaded RoE/SOW document -- see routes/security_dashboard_routes.py's
    roe/parse-scope) -- absent means no temporal restriction, same
    back-compat default as an engagement with no target scope declared.

    Server-local date/time -- this fork has no per-engagement timezone
    concept anywhere else (every scheduled-reminder check elsewhere in the
    codebase makes the same simplification), so a distributed team
    spanning timezones should express authorized_hours generously or rely
    on blackout_dates instead.

    Returns (violation, reason) -- reason is empty when violation is False.
    """
    now = datetime.now()
    try:
        blackout = json.loads(blackout_dates_json or "[]")
    except (json.JSONDecodeError, TypeError):
        blackout = []
    today = now.strftime("%Y-%m-%d")
    if today in blackout:
        return True, f"{today} is a blackout date for this engagement"

    hours = (authorized_hours or "").strip()
    if hours:
        m = _AUTHORIZED_HOURS_RE.match(hours)
        if m:
            start_h, start_m, end_h, end_m = (int(g) for g in m.groups())
            start = start_h * 60 + start_m
            end = end_h * 60 + end_m
            now_minutes = now.hour * 60 + now.minute
            # end < start means the window crosses midnight (e.g. "22:00-02:00").
            in_window = (start <= now_minutes <= end) if start <= end else (now_minutes >= start or now_minutes <= end)
            if not in_window:
                return True, (
                    f"current time {now.strftime('%H:%M')} is outside the authorized "
                    f"testing window ({hours}, server-local)"
                )
    return False, ""


def check_scope(
    engagement_id: str | None,
    target: str,
    tool_name: str,
    override: bool = False,
    override_reason: str = "",
) -> str | None:
    """Enforce an engagement's declared scope against `target`.

    Returns None if the call may proceed:
      - no engagement_id given (back-compat -- every existing call site
        that predates this feature keeps working unscoped/unenforced), or
      - the engagement_id doesn't resolve to a real engagement, or
      - the engagement has no scope declared and target isn't in
        out_of_scope, or
      - target matches the declared scope and isn't in out_of_scope, and
        *now* is inside the engagement's authorized testing window (Phase
        I -- see _check_temporal_window; independent of target scope, an
        in-scope target run outside authorized hours or on a blackout
        date is still a violation), or
      - target/time is out of scope but `override=True` was supplied --
        this is always audit-logged as its own flagged outcome
        (`scope_override`), never a silent pass-through.

    Returns an mcp_error() string (telling the caller exactly how to
    override) if the call must be blocked -- also always logged, as
    `blocked_out_of_scope`.

    A failure to read the engagement DB fails *open* (same policy as
    _check_rate_limit): a scope-check outage must never itself become a
    denial-of-service against real engagement work.
    """
    if not engagement_id:
        return None
    try:
        conn = _get_engagement_db()
        try:
            row = conn.execute(
                "SELECT scope, out_of_scope, authorized_hours, blackout_dates FROM engagements WHERE id=?",
                (engagement_id,),
            ).fetchone()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        logger.warning("check_scope: could not read engagement %r -- failing open", engagement_id, exc_info=True)
        return None
    if row is None:
        return None
    try:
        scope = json.loads(row["scope"] or "[]")
        out_of_scope = json.loads(row["out_of_scope"] or "[]")
    except (json.JSONDecodeError, TypeError):
        return None

    target_violation = _target_matches(target, out_of_scope) or (bool(scope) and not _target_matches(target, scope))
    # sqlite3.Row supports mapping-style access but not .get() -- these two
    # columns may also be absent on a Row fetched before the Phase I
    # migration ran in this same process (a brand-new connection always
    # sees the migrated schema, but be defensive rather than assume).
    try:
        temporal_violation, temporal_reason = _check_temporal_window(row["authorized_hours"], row["blackout_dates"])
    except (IndexError, KeyError):
        temporal_violation, temporal_reason = False, ""
    violation = target_violation or temporal_violation
    if not violation:
        return None

    if override:
        _log_invocation(
            tool_name, [target], "n/a", None, "scope_override",
            override_reason or "(no reason given)", engagement_id=engagement_id,
        )
        return None

    detail = temporal_reason if temporal_violation and not target_violation else ""
    _log_invocation(
        tool_name, [target], "n/a", None, "blocked_out_of_scope", detail,
        engagement_id=engagement_id,
    )
    if temporal_violation and not target_violation:
        return mcp_error(
            "out_of_scope",
            f"{temporal_reason}. Pass override_scope=true and override_reason=\"...\" "
            "to proceed anyway (always logged to the audit trail).",
        )
    return mcp_error(
        "out_of_scope",
        f"{target!r} is outside engagement {engagement_id!r}'s authorized scope. "
        "Pass override_scope=true and override_reason=\"...\" to proceed anyway "
        "(always logged to the audit trail).",
    )


# The three inputSchema properties every scope-enforced tool adds, shared so
# the description text (and its meaning) stays identical across every
# server rather than drifting copy-by-copy.
SCOPE_ARG_PROPERTIES = {
    "engagement_id": {
        "type": "string",
        "description": (
            "Engagement (\"Project\") this call is scoped to -- its declared "
            "scope/out_of_scope is enforced against the target, if set. "
            "Auto-injected for sessions linked to a Project; pass explicitly "
            "to target a different engagement within the same session."
        ),
    },
    "override_scope": {
        "type": "boolean",
        "default": False,
        "description": "Proceed even if the target is outside the engagement's declared scope. Always logged as its own flagged audit outcome (scope_override), never silent.",
    },
    "override_reason": {
        "type": "string",
        "default": "",
        "description": "Why this override is authorized -- recorded in the audit log alongside the scope_override outcome.",
    },
}


def check_scope_from_args(arguments: dict, target: str, tool_name: str) -> str | None:
    """Convenience wrapper over check_scope() for the common case: pull
    engagement_id/override_scope/override_reason out of a tool's raw
    `arguments` dict. Every scope-enforced tool handler's check is one line:
        if err := check_scope_from_args(arguments, target, "nmap_scan"):
            return [TextContent(type="text", text=err)]
    """
    return check_scope(
        arguments.get("engagement_id"),
        target,
        tool_name,
        override=bool(arguments.get("override_scope", False)),
        override_reason=arguments.get("override_reason", ""),
    )


def validate_ip(value: str) -> str | None:
    """Return None if value is a valid IP/CIDR/hostname, or an mcp_error string."""
    try:
        ipaddress.ip_network(value, strict=False)
        return None
    except ValueError:
        pass
    if _is_valid_hostname(value):
        return None
    return mcp_error("invalid_target", f"{value!r} is not a valid IP, CIDR range, or hostname")


def reject_option(value: str) -> str | None:
    """Return an mcp_error if a positional value would be read as an option."""
    if value.startswith("-"):
        return mcp_error("invalid_argument", "Value must not start with '-'")
    return None


def validate_url(url: str) -> str | None:
    """Return None if url is a valid http/https URL, or an mcp_error string."""
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            return mcp_error("invalid_url", f"URL scheme must be http or https (got {p.scheme!r})")
        if not p.netloc:
            return mcp_error("invalid_url", "URL must include a hostname")
        return None
    except Exception:  # noqa: BLE001
        return mcp_error("invalid_url", f"Could not parse URL: {url!r}")


def validate_domain(domain: str) -> str | None:
    """Return None if domain is a valid hostname/domain, or an mcp_error string."""
    if not _is_valid_hostname(domain):
        return mcp_error("invalid_domain", f"{domain!r} is not a valid domain name")
    return None


def _is_valid_hostname(h: str) -> bool:
    if not h or len(h) > 253:
        return False
    h = h.rstrip(".")
    return bool(
        re.match(
            r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*"
            r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$",
            h,
        )
    )
