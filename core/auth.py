"""Local user login, role permissions, and append only audit log."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
import secrets
import sqlite3
from typing import Any, Dict, List, Optional

from .config import settings

SESSION_COOKIE_NAME = "fortis_session"
SESSION_TTL_HOURS = 12

_TIER1_PERMISSIONS = frozenset({
    "view_engagements",
    "create_engagement",
    "upload_evidence",
    "chat",
    "soc_triage",
    "export_iocs",
})

_TIER2_PERMISSIONS = _TIER1_PERMISSIONS | frozenset({
    "generate_report",
    "close_engagement",
    "refresh_kev",
    "clear_chat",
})

_ADMIN_PERMISSIONS = _TIER2_PERMISSIONS | frozenset({
    "delete_engagement",
    "view_audit_logs",
    "manage_models",
    "manage_users",
})

ROLE_PERMISSIONS: Dict[str, frozenset] = {
    "tier1_analyst": _TIER1_PERMISSIONS,
    "tier2_responder": _TIER2_PERMISSIONS,
    "soc_admin": _ADMIN_PERMISSIONS,
}

DEFAULT_USERS = (
    ("tier1", "Tier1!Fortis2026", "tier1_analyst"),
    ("tier2", "Tier2!Fortis2026", "tier2_responder"),
    ("admin", "Admin!Fortis2026", "soc_admin"),
)

_AUTH_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL REFERENCES users(username) ON DELETE CASCADE,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    outcome TEXT NOT NULL,
    detail TEXT DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_audit_log_id ON audit_log(id DESC);
"""


def _now_dt() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now_dt().strftime("%Y-%m-%dT%H:%M:%SZ")


@contextmanager
def _conn():
    conn = sqlite3.connect(settings.db_path, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def is_auth_enabled() -> bool:
    """Return whether authentication checks are active."""
    return os.getenv("FORTIS_AUTH_ENABLED", "1").strip().lower() not in ("0", "false", "no")


def hash_password(password: str) -> str:
    """Hash a password with PBKDF2 SHA256 and a random salt."""
    salt = secrets.token_hex(16)
    iterations = 120000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Check a plaintext password against a stored PBKDF2 hash."""
    if not password or not stored_hash:
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        iterations = int(parts[1])
    except ValueError:
        return False
    salt = parts[2]
    expected = parts[3]
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), iterations).hex()
    return hmac.compare_digest(actual, expected)


def init_auth_db() -> None:
    """Initialise auth tables and seed default SOC accounts when empty."""
    with _conn() as conn:
        conn.executescript(_AUTH_SCHEMA)
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            now = _now_iso()
            for username, password, role in DEFAULT_USERS:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (username, hash_password(password), role, now),
                )


def create_user(username: str, password: str, role: str) -> Dict[str, Any]:
    """Create a new user account with a validated SOC role."""
    clean_user = (username or "").strip()
    if not clean_user or not password:
        raise ValueError("Username and password are required.")
    if role not in ROLE_PERMISSIONS:
        raise ValueError(f"Unknown role '{role}'.")
    init_auth_db()
    now = _now_iso()
    with _conn() as conn:
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                (clean_user, hash_password(password), role, now),
            )
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"User '{clean_user}' already exists.") from exc
    log_audit_event(clean_user, role, "create_user", f"user:{clean_user}", "allow")
    return {"username": clean_user, "role": role, "created_at": now}


def list_users() -> List[Dict[str, Any]]:
    """List usernames and roles without exposing password hashes."""
    init_auth_db()
    with _conn() as conn:
        rows = conn.execute(
            "SELECT username, role, created_at FROM users ORDER BY username ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def has_permission(role: str, permission: str) -> bool:
    """Return True if the role grants the given permission."""
    return permission in ROLE_PERMISSIONS.get(role, frozenset())


def log_audit_event(
    username: str,
    role: str,
    action: str,
    resource: str,
    outcome: str,
    detail: str = "",
) -> int:
    """Append an immutable entry to the activity audit log."""
    init_auth_db()
    with _conn() as conn:
        cur = conn.execute(
            "INSERT INTO audit_log (timestamp, username, role, action, resource, outcome, detail) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (_now_iso(), username or "unknown", role or "unknown", action, resource, outcome, detail or ""),
        )
        return int(cur.lastrowid)


def list_audit_logs(limit: int = 200) -> List[Dict[str, Any]]:
    """Return the most recent audit log records."""
    init_auth_db()
    bounded = max(1, min(1000, int(limit)))
    with _conn() as conn:
        rows = conn.execute(
            "SELECT id, timestamp, username, role, action, resource, outcome, detail "
            "FROM audit_log ORDER BY id DESC LIMIT ?",
            (bounded,),
        ).fetchall()
        return [dict(r) for r in rows]


def authenticate(username: str, password: str) -> Optional[Dict[str, Any]]:
    """Verify credentials and issue a session token on success."""
    init_auth_db()
    clean_user = (username or "").strip()
    with _conn() as conn:
        row = conn.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()

    if not row or not verify_password(password, row["password_hash"]):
        log_audit_event(
            clean_user or "unknown",
            row["role"] if row else "unknown",
            "login_failed",
            "auth",
            "deny",
            "Invalid username or password",
        )
        return None

    token = secrets.token_urlsafe(32)
    now_dt = _now_dt()
    created_at = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires_at = (now_dt + timedelta(hours=SESSION_TTL_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    role = row["role"]

    with _conn() as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, role, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
            (token, row["username"], role, created_at, expires_at),
        )

    log_audit_event(row["username"], role, "login_success", "auth", "allow")
    return {
        "token": token,
        "username": row["username"],
        "role": role,
        "permissions": sorted(ROLE_PERMISSIONS.get(role, frozenset())),
        "expires_at": expires_at,
    }


def get_session(token: str) -> Optional[Dict[str, Any]]:
    """Resolve an active, unexpired session token."""
    if not token:
        return None
    init_auth_db()
    with _conn() as conn:
        row = conn.execute(
            "SELECT username, role, expires_at FROM sessions WHERE token = ?",
            (token,),
        ).fetchone()
        if not row:
            return None
        expires_dt = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
        if expires_dt <= _now_dt():
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            return None

    role = row["role"]
    return {
        "username": row["username"],
        "role": role,
        "permissions": sorted(ROLE_PERMISSIONS.get(role, frozenset())),
        "expires_at": row["expires_at"],
    }


def revoke_session(token: str) -> bool:
    """Delete an active session token and record the logout."""
    if not token:
        return False
    init_auth_db()
    with _conn() as conn:
        row = conn.execute(
            "SELECT username, role FROM sessions WHERE token = ?",
            (token,),
        ).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    log_audit_event(row["username"], row["role"], "logout", "auth", "allow")
    return True
