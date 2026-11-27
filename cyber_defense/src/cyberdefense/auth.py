"""
CyberDefense Authentication & Many-to-Many Access Store
=======================================================
Manages SQLite persistence for:
  - Admins (dashboard users authenticated via salted PBKDF2-HMAC-SHA256 passwords)
  - Businesses (client applications authenticated via business_id + business_secret)
  - Many-to-many admin_business_access permissions scoping dashboard visibility
"""

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from typing import Any

from cyberdefense.config import PROJECT_ROOT, settings


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_secret(secret: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt.encode("utf-8"), 100_000).hex()


def _verify_secret(secret: str, salt: str, expected_hash: str) -> bool:
    return hmac.compare_digest(_hash_secret(secret, salt), expected_hash)


def _load_or_create_signing_key() -> bytes:
    env_key = os.getenv("CYBERDEFENSE_AUTH_SECRET", "").strip()
    if env_key:
        return env_key.encode("utf-8")

    secret_file = PROJECT_ROOT / ".auth_secret"
    if secret_file.exists():
        raw = secret_file.read_text(encoding="utf-8").strip()
        if raw:
            return raw.encode("utf-8")

    generated = secrets.token_hex(32)
    try:
        secret_file.write_text(generated, encoding="utf-8")
    except OSError:
        pass
    return generated.encode("utf-8")


class AuthStore:
    """SQLite-backed credential store and many-to-many permission manager."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path or settings.data.db_path)
        self._signing_key = _load_or_create_signing_key()
        self.init_db()

    @contextmanager
    def _connect(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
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

    def init_db(self) -> None:
        """Create auth tables if absent. Accounts are provisioned explicitly with zero seeded creds."""
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS admins (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    display_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS businesses (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    secret_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS admin_business_access (
                    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
                    business_id TEXT NOT NULL REFERENCES businesses(id) ON DELETE CASCADE,
                    granted_at TEXT NOT NULL,
                    PRIMARY KEY (admin_id, business_id)
                );
                """
            )

    # ── Session Tokens ──────────────────────────────────────────

    def create_session_token(self, admin_id: int, username: str, ttl_seconds: int = 86400) -> str:
        payload = {
            "admin_id": admin_id,
            "username": username,
            "exp": int(time.time()) + ttl_seconds,
        }
        body = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
        sig = hmac.new(self._signing_key, body.encode("ascii"), hashlib.sha256).hexdigest()
        return f"{body}.{sig}"

    def verify_session_token(self, token: str | None) -> dict[str, Any] | None:
        if not token or "." not in token:
            return None
        body, _, sig = token.partition(".")
        expected_sig = hmac.new(self._signing_key, body.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        try:
            payload = json.loads(base64.urlsafe_b64decode(body.encode("ascii")).decode("utf-8"))
        except Exception:
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        admin = self.get_admin_by_id(int(payload.get("admin_id", -1)))
        return admin

    # ── Admin Operations ────────────────────────────────────────

    @staticmethod
    def validate_strong_password(password: str, min_length: int = 10) -> None:
        """Require high-entropy passwords across all SOC admin accounts."""
        if len(password) < min_length:
            raise ValueError(f"Password must be at least {min_length} characters.")
        has_lower = any(c.islower() for c in password)
        has_upper = any(c.isupper() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = any(not c.isalnum() for c in password)
        if not (has_lower and has_upper and (has_digit or has_symbol)):
            raise ValueError("Password must include uppercase, lowercase, and at least one number or symbol.")

    def register_admin(self, username: str, password: str, display_name: str = "") -> dict[str, Any]:
        clean_user = username.strip().lower()
        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", clean_user):
            raise ValueError("Username must be 3-32 lowercase alphanumeric, '_', '.', or '-' characters.")
        self.validate_strong_password(password)

        salt = secrets.token_hex(16)
        now = _utc_now_iso()
        label = display_name.strip() or clean_user
        with self._connect() as conn:
            existing = conn.execute("SELECT id FROM admins WHERE username = ?", (clean_user,)).fetchone()
            if existing:
                raise ValueError(f"Admin '{clean_user}' already exists.")
            cur = conn.execute(
                "INSERT INTO admins (username, display_name, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                (clean_user, label, _hash_secret(password, salt), salt, now),
            )
            return {
                "id": int(cur.lastrowid),
                "username": clean_user,
                "display_name": label,
                "created_at": now,
            }

    def create_admin_for_business(
        self,
        username: str,
        password: str,
        business_id: str,
        display_name: str = "",
    ) -> dict[str, Any]:
        """Create a new admin account and grant it access strictly to one authorized business."""
        admin = self.register_admin(username, password, display_name)
        link = self.grant_access(admin["username"], business_id)
        return {"admin": admin, "access": link}

    def set_admin_password(self, username: str, new_password: str, display_name: str = "") -> dict[str, Any]:
        """Create or rotate an admin account password in SQLite."""
        clean_user = username.strip().lower()
        if not re.fullmatch(r"[a-z0-9_.-]{3,32}", clean_user):
            raise ValueError("Username must be 3-32 lowercase alphanumeric, '_', '.', or '-' characters.")
        self.validate_strong_password(new_password)

        salt = secrets.token_hex(16)
        pw_hash = _hash_secret(new_password, salt)
        now = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute("SELECT id, display_name FROM admins WHERE username = ?", (clean_user,)).fetchone()
            if row:
                label = display_name.strip() or row["display_name"]
                conn.execute(
                    "UPDATE admins SET password_hash = ?, salt = ?, display_name = ? WHERE id = ?",
                    (pw_hash, salt, label, row["id"]),
                )
                return {"id": row["id"], "username": clean_user, "display_name": label, "updated": True}
            label = display_name.strip() or clean_user
            cur = conn.execute(
                "INSERT INTO admins (username, display_name, password_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                (clean_user, label, pw_hash, salt, now),
            )
            return {"id": int(cur.lastrowid), "username": clean_user, "display_name": label, "updated": False}

    def authenticate_admin(self, username: str, password: str) -> dict[str, Any] | None:
        clean_user = username.strip().lower()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM admins WHERE username = ?", (clean_user,)).fetchone()
            if not row or not _verify_secret(password, row["salt"], row["password_hash"]):
                return None
            return {
                "id": row["id"],
                "username": row["username"],
                "display_name": row["display_name"],
                "created_at": row["created_at"],
            }

    def get_admin_by_id(self, admin_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, display_name, created_at FROM admins WHERE id = ?",
                (admin_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_admins(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, display_name, created_at FROM admins ORDER BY username"
            ).fetchall()
            return [dict(r) for r in rows]

    # ── Business Client Operations ──────────────────────────────

    def create_business(
        self,
        business_id: str,
        name: str,
        secret: str,
        owner_admin_id: int | None = None,
    ) -> dict[str, Any]:
        clean_id = business_id.strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]{2,48}", clean_id):
            raise ValueError("Business ID must be 2-48 lowercase alphanumeric, '_' or '-' characters.")
        if len(secret) < 6:
            raise ValueError("Business secret must be at least 6 characters.")
        clean_name = name.strip() or clean_id

        salt = secrets.token_hex(16)
        now = _utc_now_iso()
        with self._connect() as conn:
            if conn.execute("SELECT id FROM businesses WHERE id = ?", (clean_id,)).fetchone():
                raise ValueError(f"Business '{clean_id}' already exists.")
            conn.execute(
                "INSERT INTO businesses (id, name, secret_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                (clean_id, clean_name, _hash_secret(secret, salt), salt, now),
            )
            if owner_admin_id is not None:
                conn.execute(
                    "INSERT OR IGNORE INTO admin_business_access (admin_id, business_id, granted_at) VALUES (?, ?, ?)",
                    (owner_admin_id, clean_id, now),
                )
        return {"id": clean_id, "name": clean_name, "created_at": now}

    def set_business_secret(
        self,
        business_id: str,
        new_secret: str,
        name: str = "",
        owner_admin_username: str | None = None,
    ) -> dict[str, Any]:
        """Create or rotate a business client's secret in SQLite."""
        clean_id = business_id.strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]{2,48}", clean_id):
            raise ValueError("Business ID must be 2-48 lowercase alphanumeric, '_' or '-' characters.")
        if len(new_secret) < 6:
            raise ValueError("Business secret must be at least 6 characters.")

        salt = secrets.token_hex(16)
        sec_hash = _hash_secret(new_secret, salt)
        now = _utc_now_iso()
        with self._connect() as conn:
            row = conn.execute("SELECT id, name FROM businesses WHERE id = ?", (clean_id,)).fetchone()
            if row:
                clean_name = name.strip() or row["name"]
                conn.execute(
                    "UPDATE businesses SET secret_hash = ?, salt = ?, name = ? WHERE id = ?",
                    (sec_hash, salt, clean_name, clean_id),
                )
                updated = True
            else:
                clean_name = name.strip() or clean_id
                conn.execute(
                    "INSERT INTO businesses (id, name, secret_hash, salt, created_at) VALUES (?, ?, ?, ?, ?)",
                    (clean_id, clean_name, sec_hash, salt, now),
                )
                updated = False

            if owner_admin_username:
                admin = conn.execute(
                    "SELECT id FROM admins WHERE username = ?",
                    (owner_admin_username.strip().lower(),),
                ).fetchone()
                if admin:
                    conn.execute(
                        "INSERT OR IGNORE INTO admin_business_access (admin_id, business_id, granted_at) VALUES (?, ?, ?)",
                        (admin["id"], clean_id, now),
                    )
            return {"id": clean_id, "name": clean_name, "updated": updated}

    def authenticate_business(self, business_id: str | None, secret: str | None) -> dict[str, Any] | None:
        if not business_id or not secret:
            return None
        clean_id = business_id.strip().lower()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM businesses WHERE id = ?", (clean_id,)).fetchone()
            if not row or not _verify_secret(secret, row["salt"], row["secret_hash"]):
                return None
            return {
                "id": row["id"],
                "name": row["name"],
                "created_at": row["created_at"],
            }

    # ── Many-to-Many Access Control ─────────────────────────────

    def list_businesses(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, name, created_at FROM businesses ORDER BY id"
            ).fetchall()
            return [dict(r) for r in rows]

    def list_admin_businesses(self, admin_id: int) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT b.id, b.name, b.created_at, aba.granted_at
                FROM businesses b
                JOIN admin_business_access aba ON aba.business_id = b.id
                WHERE aba.admin_id = ?
                ORDER BY b.name
                """,
                (admin_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def admin_has_business_access(self, admin_id: int, business_id: str) -> bool:
        clean_id = business_id.strip().lower()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM admin_business_access WHERE admin_id = ? AND business_id = ?",
                (admin_id, clean_id),
            ).fetchone()
            return row is not None

    def grant_access(self, target_username: str, business_id: str) -> dict[str, Any]:
        clean_user = target_username.strip().lower()
        clean_id = business_id.strip().lower()
        now = _utc_now_iso()
        with self._connect() as conn:
            admin = conn.execute("SELECT id, username FROM admins WHERE username = ?", (clean_user,)).fetchone()
            if not admin:
                raise KeyError(f"Admin '{clean_user}' not found.")
            biz = conn.execute("SELECT id, name FROM businesses WHERE id = ?", (clean_id,)).fetchone()
            if not biz:
                raise KeyError(f"Business '{clean_id}' not found.")
            conn.execute(
                "INSERT OR IGNORE INTO admin_business_access (admin_id, business_id, granted_at) VALUES (?, ?, ?)",
                (admin["id"], biz["id"], now),
            )
            return {"admin_username": admin["username"], "business_id": biz["id"], "granted_at": now}

    def revoke_access(self, target_username: str, business_id: str) -> bool:
        clean_user = target_username.strip().lower()
        clean_id = business_id.strip().lower()
        with self._connect() as conn:
            admin = conn.execute("SELECT id FROM admins WHERE username = ?", (clean_user,)).fetchone()
            if not admin:
                raise KeyError(f"Admin '{clean_user}' not found.")
            cur = conn.execute(
                "DELETE FROM admin_business_access WHERE admin_id = ? AND business_id = ?",
                (admin["id"], clean_id),
            )
            return cur.rowcount > 0

    def list_access_matrix(self, admin_id: int) -> list[dict[str, Any]]:
        """For each business accessible to admin_id, list all authorized admin usernames."""
        businesses = self.list_admin_businesses(admin_id)
        if not businesses:
            return []
        with self._connect() as conn:
            result = []
            for biz in businesses:
                rows = conn.execute(
                    """
                    SELECT a.username, a.display_name
                    FROM admins a
                    JOIN admin_business_access aba ON aba.admin_id = a.id
                    WHERE aba.business_id = ?
                    ORDER BY a.username
                    """,
                    (biz["id"],),
                ).fetchall()
                result.append({
                    "id": biz["id"],
                    "name": biz["name"],
                    "admins": [dict(r) for r in rows],
                })
            return result

    def reset_for_tests(self) -> None:
        """Drop and re-initialize empty auth tables cleanly for tests."""
        with self._connect() as conn:
            conn.executescript(
                """
                DROP TABLE IF EXISTS admin_business_access;
                DROP TABLE IF EXISTS businesses;
                DROP TABLE IF EXISTS admins;
                """
            )
        self.init_db()


auth_store = AuthStore()
