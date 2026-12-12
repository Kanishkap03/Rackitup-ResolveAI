
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import sqlite3

from auth import (
    ALLOWED_THEMES,
    VALID_ROLES,
    can_assign_ticket,
    can_delete_ticket,
    can_respond_to_ticket,
    can_update_status,
    can_view_ticket,
    generate_session_token,
    hash_password,
    hash_session_token,
    normalize_email,
    require_admin,
    require_authenticated,
    validate_full_name,
    validate_job_title,
    validate_phone,
    verify_password,
)

SESSION_TTL_HOURS = 24 * 7

LOGIN_MAX_ATTEMPTS = 5
LOGIN_ATTEMPT_WINDOW_SECONDS = 900
LOGIN_LOCKOUT_SECONDS = 60
LOGIN_MAX_LOCKOUT_SECONDS = 300

DB_NAME = "resolveai.db"

ALLOWED_DEPARTMENTS = (
    "Finance & Payments",
    "Order Management",
    "Product Support",
    "Returns Department",
    "Account Support",
    "Technical Team",
    "Customer Experience",
    "General Support",
)

_CATEGORY_TO_DEPARTMENT = {
    "payment & billing": "Finance & Payments",
    "payment": "Finance & Payments",
    "order & delivery": "Order Management",
    "delivery": "Order Management",
    "product issues": "Product Support",
    "product": "Product Support",
    "returns & refunds": "Returns Department",
    "account & subscription": "Account Support",
    "technical support": "Technical Team",
    "service quality": "Customer Experience",
    "service": "Customer Experience",
    "general enquiry": "General Support",
    "general": "General Support",
}


def _default_department_for_category(category):
    return _CATEGORY_TO_DEPARTMENT.get((category or "").strip().lower(), "General Support")


DEFAULT_SLA_POLICIES = {
    "Critical": (15, 240),     # 15m response, 4h resolution
    "High": (60, 480),         # 1h response, 8h resolution
    "Medium": (240, 1440),     # 4h response, 24h resolution
    "Low": (1440, 4320),       # 24h response, 72h resolution
}

SLA_PRIORITIES = ("Critical", "High", "Medium", "Low")
ESCALATION_PRIORITIES = ("Critical", "High")
APPROACHING_RATIO = 0.25


def get_connection():
    """Create a connection to the SQLite database."""
    return sqlite3.connect(DB_NAME)


def create_table():
    """Create the tickets table if needed and migrate missing columns."""

    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tickets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                customer_name TEXT NOT NULL,
                complaint TEXT NOT NULL,
                category TEXT DEFAULT 'General',
                priority TEXT DEFAULT 'Medium',
                sentiment TEXT DEFAULT 'Neutral',
                summary TEXT,
                suggested_reply TEXT,
                status TEXT DEFAULT 'Open',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                department TEXT DEFAULT 'General Support',
                priority_reason TEXT DEFAULT '',
                customer_id INTEGER,
                assigned_agent_id INTEGER,
                support_response TEXT DEFAULT '',
                updated_at TIMESTAMP,
                resolution_recommendations TEXT DEFAULT '',
                first_response_at TIMESTAMP,
                resolved_at TIMESTAMP,
                escalated INTEGER NOT NULL DEFAULT 0
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS sla_policies (
                priority TEXT PRIMARY KEY,
                first_response_minutes INTEGER NOT NULL,
                resolution_minutes INTEGER NOT NULL,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_by INTEGER
            )
        """)
        for prio, (resp_min, res_min) in DEFAULT_SLA_POLICIES.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO sla_policies (priority, first_response_minutes, resolution_minutes)
                VALUES (?, ?, ?)
                """,
                (prio, int(resp_min), int(res_min)),
            )

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'customer',
                department TEXT DEFAULT '',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                phone TEXT DEFAULT '',
                job_title TEXT DEFAULT '',
                theme_preference TEXT NOT NULL DEFAULT 'System Default'
            )
        """)

        user_cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "phone" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN phone TEXT DEFAULT ''")
        if "job_title" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN job_title TEXT DEFAULT ''")
        if "theme_preference" not in user_cols:
            conn.execute(
                "ALTER TABLE users ADD COLUMN theme_preference TEXT NOT NULL DEFAULT 'System Default'"
            )

        conn.execute("""
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                expires_at TIMESTAMP NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS login_attempts (
                attempt_key TEXT PRIMARY KEY,
                failed_count INTEGER NOT NULL DEFAULT 0,
                first_failed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                locked_until TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS complaint_intelligence_cache (
                cache_key TEXT PRIMARY KEY,
                ticket_fingerprint TEXT NOT NULL,
                ticket_count INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                generated_by INTEGER
            )
        """)

        cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(tickets)").fetchall()
        }
        if "department" not in cols:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN department TEXT DEFAULT 'General Support'"
            )
            existing_rows = conn.execute("SELECT id, category FROM tickets").fetchall()
            for ticket_id, category in existing_rows:
                conn.execute(
                    "UPDATE tickets SET department = ? WHERE id = ?",
                    (_default_department_for_category(category), ticket_id),
                )
        else:
            missing_rows = conn.execute(
                "SELECT id, category FROM tickets WHERE department IS NULL OR TRIM(department) = ''"
            ).fetchall()
            for ticket_id, category in missing_rows:
                conn.execute(
                    "UPDATE tickets SET department = ? WHERE id = ?",
                    (_default_department_for_category(category), ticket_id),
                )

        if "priority_reason" not in cols:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN priority_reason TEXT DEFAULT ''"
            )
        if "customer_id" not in cols:
            conn.execute("ALTER TABLE tickets ADD COLUMN customer_id INTEGER")
        if "assigned_agent_id" not in cols:
            conn.execute("ALTER TABLE tickets ADD COLUMN assigned_agent_id INTEGER")
        if "support_response" not in cols:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN support_response TEXT DEFAULT ''"
            )
        if "updated_at" not in cols:
            conn.execute("ALTER TABLE tickets ADD COLUMN updated_at TIMESTAMP")
        if "resolution_recommendations" not in cols:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN resolution_recommendations TEXT DEFAULT ''"
            )
        if "first_response_at" not in cols:
            conn.execute("ALTER TABLE tickets ADD COLUMN first_response_at TIMESTAMP")
            conn.execute(
                """
                UPDATE tickets
                SET first_response_at = COALESCE(updated_at, created_at)
                WHERE TRIM(COALESCE(support_response, '')) != ''
                  AND first_response_at IS NULL
                """
            )
        if "resolved_at" not in cols:
            conn.execute("ALTER TABLE tickets ADD COLUMN resolved_at TIMESTAMP")
            conn.execute(
                """
                UPDATE tickets
                SET resolved_at = COALESCE(updated_at, created_at)
                WHERE status = 'Resolved'
                  AND resolved_at IS NULL
                """
            )
        if "escalated" not in cols:
            conn.execute(
                "ALTER TABLE tickets ADD COLUMN escalated INTEGER NOT NULL DEFAULT 0"
            )

        # Backfill any partial rows without overwriting existing timestamps
        conn.execute(
            """
            UPDATE tickets
            SET first_response_at = COALESCE(updated_at, created_at)
            WHERE TRIM(COALESCE(support_response, '')) != ''
              AND first_response_at IS NULL
            """
        )
        conn.execute(
            """
            UPDATE tickets
            SET resolved_at = COALESCE(updated_at, created_at)
            WHERE status = 'Resolved'
              AND resolved_at IS NULL
            """
        )

    _bootstrap_env_admin_if_configured()


def _bootstrap_env_admin_if_configured():
    """Optionally initialize a first admin from environment variables if no admin exists."""
    env_email = os.environ.get("RESOLVEAI_ADMIN_EMAIL", "").strip()
    env_password = os.environ.get("RESOLVEAI_ADMIN_PASSWORD", "")
    env_name = os.environ.get("RESOLVEAI_ADMIN_NAME", "Workspace Admin").strip() or "Workspace Admin"
    if not env_email or not env_password:
        return
    if has_admin_user():
        return
    try:
        bootstrap_admin(env_name, env_email, env_password)
    except Exception:
        pass


_USER_SELECT_COLS = (
    "id, full_name, email, role, department, is_active, created_at, "
    "COALESCE(phone, ''), COALESCE(job_title, ''), COALESCE(theme_preference, 'System Default')"
)


def _user_row_to_dict(row):
    if not row:
        return None
    theme = row[9] if len(row) > 9 and row[9] in ALLOWED_THEMES else "System Default"
    return {
        "id": row[0],
        "full_name": row[1],
        "email": row[2],
        "role": row[3],
        "department": row[4] or "",
        "is_active": bool(row[5]),
        "created_at": row[6],
        "phone": row[7] if len(row) > 7 else "",
        "job_title": row[8] if len(row) > 8 else "",
        "theme_preference": theme,
    }


def has_admin_user() -> bool:
    """Return True if at least one admin account exists."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT 1 FROM users WHERE role = 'admin' LIMIT 1"
        ).fetchone()
        return row is not None


def get_user_by_id(user_id):
    """Fetch an active or inactive user record by ID without password hash."""
    if user_id is None:
        return None
    with get_connection() as conn:
        row = conn.execute(
            f"""
            SELECT {_USER_SELECT_COLS}
            FROM users
            WHERE id = ?
            """,
            (int(user_id),),
        ).fetchone()
        return _user_row_to_dict(row)


def bootstrap_admin(full_name: str, email: str, password: str) -> int:
    """Create the initial admin account only when no admin exists yet."""
    if has_admin_user():
        raise PermissionError("An administrator account already exists.")
    clean_name = validate_full_name(full_name)
    clean_email = normalize_email(email)
    pw_hash = hash_password(password)

    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?", (clean_email,)
        ).fetchone()
        if existing:
            raise ValueError("An account with this email already exists.")
        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, department, is_active)
            VALUES (?, ?, ?, 'admin', '', 1)
            """,
            (clean_name, clean_email, pw_hash),
        )
        return cursor.lastrowid


def register_customer(full_name: str, email: str, password: str) -> int:
    """Register a new customer account (role is always forced to 'customer')."""
    clean_name = validate_full_name(full_name)
    clean_email = normalize_email(email)
    pw_hash = hash_password(password)

    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?", (clean_email,)
        ).fetchone()
        if existing:
            raise ValueError("An account with this email already exists.")
        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, department, is_active)
            VALUES (?, ?, ?, 'customer', '', 1)
            """,
            (clean_name, clean_email, pw_hash),
        )
        return cursor.lastrowid


def _login_attempt_key(clean_email: str) -> str:
    """Derive a non-reversible lookup key for rate-limiting failed logins."""
    return hashlib.sha256(clean_email.encode("utf-8")).hexdigest()


def authenticate_user(email: str, password: str, now_utc: datetime | None = None):
    """Authenticate a user by email and password with server-side rate limiting."""
    clean_email = normalize_email(email)
    attempt_key = _login_attempt_key(clean_email)
    now_dt = parse_utc_timestamp(now_utc) if now_utc is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)
    now_str = now_dt.strftime("%Y-%m-%d %H:%M:%S")

    lockout_error = None
    authenticated_user = None
    deactivated = False

    with get_connection() as conn:
        attempt_row = conn.execute(
            """
            SELECT failed_count, first_failed_at, locked_until
            FROM login_attempts
            WHERE attempt_key = ?
            """,
            (attempt_key,),
        ).fetchone()

        prior_count = 0
        first_failed_str = now_str
        if attempt_row:
            locked_dt = parse_utc_timestamp(attempt_row[2])
            if locked_dt is not None and locked_dt > now_dt:
                remaining = max(1, int((locked_dt - now_dt).total_seconds()))
                lockout_error = f"Too many failed login attempts. Please wait {remaining} seconds before trying again."
            else:
                first_dt = parse_utc_timestamp(attempt_row[1])
                if first_dt is not None and (now_dt - first_dt).total_seconds() <= LOGIN_ATTEMPT_WINDOW_SECONDS:
                    prior_count = int(attempt_row[0] or 0)
                    first_failed_str = attempt_row[1]

        if lockout_error is None and password:
            row = conn.execute(
                f"""
                SELECT {_USER_SELECT_COLS}, password_hash
                FROM users
                WHERE LOWER(email) = ?
                LIMIT 1
                """,
                (clean_email,),
            ).fetchone()

            verified = bool(row and verify_password(password, row[10]))
            if not verified:
                new_count = prior_count + 1
                locked_until_str = None
                lock_seconds = 0
                if new_count >= LOGIN_MAX_ATTEMPTS:
                    exponent = max(0, new_count - LOGIN_MAX_ATTEMPTS)
                    lock_seconds = min(
                        LOGIN_MAX_LOCKOUT_SECONDS,
                        LOGIN_LOCKOUT_SECONDS * (2 ** exponent),
                    )
                    locked_until_str = (now_dt + timedelta(seconds=lock_seconds)).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )

                conn.execute(
                    """
                    INSERT INTO login_attempts (attempt_key, failed_count, first_failed_at, locked_until, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(attempt_key) DO UPDATE SET
                        failed_count = excluded.failed_count,
                        first_failed_at = excluded.first_failed_at,
                        locked_until = excluded.locked_until,
                        updated_at = excluded.updated_at
                    """,
                    (attempt_key, new_count, first_failed_str, locked_until_str, now_str),
                )
                if lock_seconds > 0:
                    lockout_error = f"Too many failed login attempts. Please wait {lock_seconds} seconds before trying again."
            elif not bool(row[5]):
                deactivated = True
            else:
                conn.execute(
                    "DELETE FROM login_attempts WHERE attempt_key = ?",
                    (attempt_key,),
                )
                authenticated_user = _user_row_to_dict(row[:10])

    if lockout_error:
        raise PermissionError(lockout_error)
    if deactivated:
        raise PermissionError("This account is deactivated. Contact an administrator.")
    return authenticated_user


def list_users_for_admin(actor: dict):
    """List all users (without password hashes). Admin only."""
    require_admin(actor)
    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT {_USER_SELECT_COLS}
            FROM users
            ORDER BY
                CASE role WHEN 'admin' THEN 0 WHEN 'agent' THEN 1 ELSE 2 END,
                id ASC
            """
        ).fetchall()
    return [_user_row_to_dict(r) for r in rows]


def list_assignable_agents(actor: dict):
    """List active support agents and admins for ticket assignment. Admin only."""
    require_admin(actor)
    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT {_USER_SELECT_COLS}
            FROM users
            WHERE is_active = 1 AND role IN ('agent', 'admin')
            ORDER BY full_name ASC
            """
        ).fetchall()
    return [_user_row_to_dict(r) for r in rows]


def create_user_by_admin(
    actor: dict,
    full_name: str,
    email: str,
    password: str,
    role: str,
    department: str = "",
) -> int:
    """Create a user of any valid role. Admin only."""
    require_admin(actor)
    clean_name = validate_full_name(full_name)
    clean_email = normalize_email(email)
    pw_hash = hash_password(password)
    if role not in VALID_ROLES:
        raise ValueError("Invalid role.")
    clean_dept = (department or "").strip()
    if role == "agent":
        if clean_dept not in ALLOWED_DEPARTMENTS:
            raise ValueError("Support agents must be assigned to a valid department.")
    else:
        clean_dept = ""

    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE LOWER(email) = ?", (clean_email,)
        ).fetchone()
        if existing:
            raise ValueError("An account with this email already exists.")
        cursor = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, department, is_active)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (clean_name, clean_email, pw_hash, role, clean_dept),
        )
        return cursor.lastrowid


def update_user_by_admin(
    actor: dict,
    user_id: int,
    role: str,
    department: str = "",
    is_active: bool = True,
) -> bool:
    """Update a user's role, department, or active status. Admin only."""
    admin_user = require_admin(actor)
    if role not in VALID_ROLES:
        raise ValueError("Invalid role.")
    clean_dept = (department or "").strip()
    if role == "agent":
        if clean_dept not in ALLOWED_DEPARTMENTS:
            raise ValueError("Support agents must be assigned to a valid department.")
    else:
        clean_dept = ""

    with get_connection() as conn:
        target = conn.execute(
            "SELECT id, role, is_active FROM users WHERE id = ?", (int(user_id),)
        ).fetchone()
        if not target:
            raise ValueError("User not found.")

        if target[0] == admin_user["id"] and (role != "admin" or not is_active):
            raise ValueError("You cannot remove your own admin privileges or deactivate yourself.")

        if target[1] == "admin" and target[2] == 1 and (role != "admin" or not is_active):
            other_admins = conn.execute(
                "SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1 AND id != ?",
                (int(user_id),),
            ).fetchone()[0]
            if other_admins == 0:
                raise ValueError("At least one active administrator must remain.")

        cursor = conn.execute(
            """
            UPDATE users
            SET role = ?, department = ?, is_active = ?
            WHERE id = ?
            """,
            (role, clean_dept, 1 if is_active else 0, int(user_id)),
        )
        if not is_active or role != target[1]:
            conn.execute(
                "DELETE FROM user_sessions WHERE user_id = ?",
                (int(user_id),),
            )
        return cursor.rowcount > 0


def update_own_profile(
    actor: dict,
    full_name: str,
    phone: str = "",
    job_title: str = "",
) -> bool:
    """Update only the authenticated user's own editable profile fields."""
    user = require_authenticated(actor)
    clean_name = validate_full_name(full_name)
    clean_phone = validate_phone(phone)
    clean_title = validate_job_title(job_title)

    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE users
            SET full_name = ?, phone = ?, job_title = ?
            WHERE id = ?
            """,
            (clean_name, clean_phone, clean_title, int(user["id"])),
        )
        if user["role"] == "customer":
            conn.execute(
                "UPDATE tickets SET customer_name = ? WHERE customer_id = ?",
                (clean_name, int(user["id"])),
            )
        return cursor.rowcount > 0


def change_own_password(
    actor: dict,
    current_password: str,
    new_password: str,
) -> bool:
    """Verify current password and update password hash for the authenticated user only."""
    user = require_authenticated(actor)
    if not current_password:
        raise ValueError("Please enter your current password.")

    with get_connection() as conn:
        row = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (int(user["id"]),),
        ).fetchone()
        if not row or not verify_password(current_password, row[0]):
            raise ValueError("Current password is incorrect.")

        new_hash = hash_password(new_password)
        cursor = conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_hash, int(user["id"])),
        )
        conn.execute(
            "DELETE FROM user_sessions WHERE user_id = ?",
            (int(user["id"]),),
        )
        return cursor.rowcount > 0


def create_user_session(user_id: int, ttl_hours: int = SESSION_TTL_HOURS) -> str:
    """Create a persistent server-side session and return its opaque raw token."""
    raw_token = generate_session_token()
    token_hash = hash_session_token(raw_token)
    expires_at = (
        datetime.now(timezone.utc) + timedelta(hours=ttl_hours)
    ).strftime("%Y-%m-%d %H:%M:%S")

    with get_connection() as conn:
        conn.execute(
            "DELETE FROM user_sessions WHERE expires_at <= CURRENT_TIMESTAMP"
        )
        conn.execute(
            """
            INSERT INTO user_sessions (user_id, token_hash, expires_at)
            VALUES (?, ?, ?)
            """,
            (int(user_id), token_hash, expires_at),
        )
    return raw_token


def validate_user_session(raw_token: str):
    """Validate an opaque session token on the backend and return the active user dict."""
    token_hash = hash_session_token(raw_token)
    if not token_hash:
        return None

    with get_connection() as conn:
        conn.execute(
            "DELETE FROM user_sessions WHERE expires_at <= CURRENT_TIMESTAMP"
        )
        session_row = conn.execute(
            """
            SELECT user_id FROM user_sessions
            WHERE token_hash = ? AND expires_at > CURRENT_TIMESTAMP
            LIMIT 1
            """,
            (token_hash,),
        ).fetchone()
        if not session_row:
            return None

        user_row = conn.execute(
            f"""
            SELECT {_USER_SELECT_COLS}
            FROM users
            WHERE id = ?
            LIMIT 1
            """,
            (int(session_row[0]),),
        ).fetchone()
        user = _user_row_to_dict(user_row)
        if not user or not user.get("is_active") or user.get("role") not in VALID_ROLES:
            conn.execute(
                "DELETE FROM user_sessions WHERE token_hash = ?",
                (token_hash,),
            )
            return None
        return user


def revoke_user_session(raw_token: str) -> bool:
    """Revoke a specific session token (used on logout)."""
    token_hash = hash_session_token(raw_token)
    if not token_hash:
        return False
    with get_connection() as conn:
        cursor = conn.execute(
            "DELETE FROM user_sessions WHERE token_hash = ?",
            (token_hash,),
        )
        return cursor.rowcount > 0


def revoke_all_user_sessions(user_id: int) -> int:
    """Revoke all active sessions for a given user."""
    with get_connection() as conn:
        cursor = conn.execute(
            "DELETE FROM user_sessions WHERE user_id = ?",
            (int(user_id),),
        )
        return cursor.rowcount


def update_own_theme(actor: dict, theme_preference: str) -> bool:
    """Persist the authenticated user's theme preference."""
    user = require_authenticated(actor)
    if theme_preference not in ALLOWED_THEMES:
        raise ValueError("Invalid theme preference.")

    with get_connection() as conn:
        cursor = conn.execute(
            "UPDATE users SET theme_preference = ? WHERE id = ?",
            (theme_preference, int(user["id"])),
        )
        return cursor.rowcount > 0


def _insert_ticket_row(name, complaint, analysis, customer_id=None, assigned_agent_id=None):
    """Internal helper to insert a ticket row after authorization checks."""
    department = analysis.get("department") or _default_department_for_category(
        analysis.get("category")
    )
    priority_reason = analysis.get("priority_reason", "")
    resolution_recs = analysis.get("resolution_recommendations", "")

    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO tickets (
                customer_name,
                complaint,
                category,
                priority,
                sentiment,
                summary,
                suggested_reply,
                department,
                priority_reason,
                customer_id,
                assigned_agent_id,
                support_response,
                resolution_recommendations
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?)
        """, (
            name,
            complaint,
            analysis["category"],
            analysis["priority"],
            analysis["sentiment"],
            analysis["summary"],
            analysis["reply"],
            department,
            priority_reason,
            customer_id,
            assigned_agent_id,
            resolution_recs,
        ))

        return cursor.lastrowid


def add_ticket(actor: dict, name, complaint, analysis, customer_id=None, assigned_agent_id=None):
    """Create a ticket after enforcing server-side authentication and ownership rules."""
    user = require_authenticated(actor)
    if user["role"] == "customer":
        effective_name = user["full_name"]
        effective_customer_id = user["id"]
        effective_agent_id = None
    else:
        effective_name = (name or "").strip()
        if not effective_name:
            raise ValueError("Customer name is required.")
        effective_customer_id = customer_id if user["role"] == "admin" else None
        effective_agent_id = assigned_agent_id if user["role"] == "admin" else None

    return _insert_ticket_row(
        effective_name,
        complaint,
        analysis,
        customer_id=effective_customer_id,
        assigned_agent_id=effective_agent_id,
    )


_TICKET_SELECT_SQL = """
    SELECT
        t.id,
        t.customer_name,
        t.complaint,
        t.category,
        t.priority,
        t.sentiment,
        t.summary,
        t.suggested_reply,
        t.status,
        t.created_at,
        t.department,
        t.priority_reason,
        t.customer_id,
        t.assigned_agent_id,
        t.support_response,
        t.updated_at,
        COALESCE(u.full_name, '') AS assigned_agent_name,
        COALESCE(t.resolution_recommendations, '') AS resolution_recommendations,
        t.first_response_at,
        t.resolved_at,
        COALESCE(t.escalated, 0) AS escalated
    FROM tickets t
    LEFT JOIN users u ON t.assigned_agent_id = u.id
"""


def _sanitize_row_for_role(row, role: str):
    """Strip internal AI triage fields before returning rows to customers."""
    if role != "customer":
        return row
    items = list(row)
    items[7] = ""   # internal AI suggested_reply hidden from customer
    items[11] = ""  # internal priority_reason hidden from customer
    items[17] = ""  # internal resolution_recommendations hidden from customer
    return tuple(items)


def get_tickets_for_user(actor: dict):
    """Return tickets scoped strictly by the authenticated user's role."""
    user = require_authenticated(actor)
    role = user["role"]
    sync_sla_escalations()

    with get_connection() as conn:
        if role == "admin":
            rows = conn.execute(
                f"{_TICKET_SELECT_SQL} ORDER BY t.id DESC"
            ).fetchall()
        elif role == "agent":
            dept = (user.get("department") or "").strip()
            if dept:
                rows = conn.execute(
                    f"{_TICKET_SELECT_SQL} WHERE t.assigned_agent_id = ? OR t.department = ? ORDER BY t.id DESC",
                    (user["id"], dept),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"{_TICKET_SELECT_SQL} WHERE t.assigned_agent_id = ? ORDER BY t.id DESC",
                    (user["id"],),
                ).fetchall()
        else:
            rows = conn.execute(
                f"{_TICKET_SELECT_SQL} WHERE t.customer_id = ? ORDER BY t.id DESC",
                (user["id"],),
            ).fetchall()

    return [_sanitize_row_for_role(r, role) for r in rows]


def _fetch_ticket_raw(ticket_id: int):
    with get_connection() as conn:
        return conn.execute(
            f"{_TICKET_SELECT_SQL} WHERE t.id = ?",
            (int(ticket_id),),
        ).fetchone()


def get_ticket_for_user(actor: dict, ticket_id: int):
    """Fetch a single ticket after enforcing RBAC view permission."""
    user = require_authenticated(actor)
    row = _fetch_ticket_raw(ticket_id)
    if not row:
        return None
    if not can_view_ticket(user, row):
        raise PermissionError("You are not authorized to access this ticket.")
    return _sanitize_row_for_role(row, user["role"])


def create_ticket_for_user(actor: dict, customer_name: str, complaint: str, analysis: dict) -> int:
    """Create a ticket enforcing customer ownership and role permissions."""
    user = require_authenticated(actor)
    if user["role"] == "customer":
        owner_id = user["id"]
        effective_name = user["full_name"]
    else:
        owner_id = None
        effective_name = (customer_name or "").strip()
        if not effective_name:
            raise ValueError("Customer name is required.")

    return _insert_ticket_row(
        effective_name,
        complaint,
        analysis,
        customer_id=owner_id,
    )


def find_duplicate_ticket_for_user(actor: dict, customer_name: str, complaint: str):
    """Find an existing duplicate ticket within the user's authorized scope."""
    user = require_authenticated(actor)
    norm_complaint = (complaint or "").strip().lower()
    with get_connection() as conn:
        if user["role"] == "customer":
            row = conn.execute(
                """
                SELECT id FROM tickets
                WHERE customer_id = ? AND LOWER(TRIM(complaint)) = ?
                ORDER BY id DESC LIMIT 1
                """,
                (user["id"], norm_complaint),
            ).fetchone()
        else:
            norm_name = (customer_name or "").strip().lower()
            row = conn.execute(
                """
                SELECT id FROM tickets
                WHERE LOWER(TRIM(customer_name)) = ? AND LOWER(TRIM(complaint)) = ?
                ORDER BY id DESC LIMIT 1
                """,
                (norm_name, norm_complaint),
            ).fetchone()
    return row[0] if row else None


def get_unresolved_tickets_for_duplicate_check(actor: dict, customer_name: str = ""):
    """Fetch unresolved tickets within the actor's RBAC scope for similarity checking."""
    user = require_authenticated(actor)
    role = user["role"]
    norm_name = (customer_name or "").strip().lower()

    with get_connection() as conn:
        if role == "customer":
            rows = conn.execute(
                """
                SELECT id, customer_name, complaint, summary, category, status, created_at
                FROM tickets
                WHERE status != 'Resolved' AND customer_id = ?
                ORDER BY id DESC
                LIMIT 50
                """,
                (user["id"],),
            ).fetchall()
        elif role == "agent":
            dept = (user.get("department") or "").strip()
            if dept:
                rows = conn.execute(
                    """
                    SELECT id, customer_name, complaint, summary, category, status, created_at
                    FROM tickets
                    WHERE status != 'Resolved' AND (assigned_agent_id = ? OR department = ?)
                    ORDER BY
                        CASE WHEN LOWER(TRIM(customer_name)) = ? THEN 0 ELSE 1 END,
                        id DESC
                    LIMIT 50
                    """,
                    (user["id"], dept, norm_name),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, customer_name, complaint, summary, category, status, created_at
                    FROM tickets
                    WHERE status != 'Resolved' AND assigned_agent_id = ?
                    ORDER BY
                        CASE WHEN LOWER(TRIM(customer_name)) = ? THEN 0 ELSE 1 END,
                        id DESC
                    LIMIT 50
                    """,
                    (user["id"], norm_name),
                ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, customer_name, complaint, summary, category, status, created_at
                FROM tickets
                WHERE status != 'Resolved'
                ORDER BY
                    CASE WHEN LOWER(TRIM(customer_name)) = ? THEN 0 ELSE 1 END,
                    id DESC
                LIMIT 50
                """,
                (norm_name,),
            ).fetchall()

    return [
        {
            "id": r[0],
            "customer_name": r[1],
            "complaint": r[2],
            "summary": r[3] or r[2],
            "category": r[4],
            "status": r[5],
            "created_at": r[6],
        }
        for r in rows
    ]


def update_status_for_user(actor: dict, ticket_id: int, status: str) -> bool:
    """Update ticket status after verifying role & ticket access."""
    user = require_authenticated(actor)
    row = _fetch_ticket_raw(ticket_id)
    if not row:
        raise ValueError("Ticket not found.")
    if not can_update_status(user, row):
        raise PermissionError("You are not authorized to update this ticket's status.")

    allowed_statuses = ["Open", "In Progress", "Resolved"]
    if status not in allowed_statuses:
        raise ValueError("Invalid ticket status")

    with get_connection() as conn:
        if status == "Resolved":
            cursor = conn.execute(
                """
                UPDATE tickets
                SET status = ?,
                    resolved_at = COALESCE(resolved_at, CURRENT_TIMESTAMP),
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (status, int(ticket_id)),
            )
        else:
            cursor = conn.execute(
                """
                UPDATE tickets
                SET status = ?,
                    resolved_at = NULL,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
                """,
                (status, int(ticket_id)),
            )
        return cursor.rowcount > 0


def assign_ticket_for_user(
    actor: dict,
    ticket_id: int,
    department: str,
    assigned_agent_id=None,
) -> bool:
    """Assign ticket department and optional support agent. Admin only."""
    user = require_authenticated(actor)
    if not can_assign_ticket(user):
        raise PermissionError("Only administrators can assign tickets to departments or agents.")
    if department not in ALLOWED_DEPARTMENTS:
        raise ValueError("Invalid support department.")

    row = _fetch_ticket_raw(ticket_id)
    if not row:
        raise ValueError("Ticket not found.")

    clean_agent_id = int(assigned_agent_id) if assigned_agent_id is not None else None
    if clean_agent_id is not None:
        agent = get_user_by_id(clean_agent_id)
        if not agent or not agent["is_active"] or agent["role"] not in ("agent", "admin"):
            raise ValueError("Assigned agent must be an active support agent or administrator.")

    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE tickets
            SET department = ?, assigned_agent_id = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (department, clean_agent_id, int(ticket_id)),
        )
        return cursor.rowcount > 0


def respond_to_ticket_for_user(actor: dict, ticket_id: int, response_text: str) -> bool:
    """Save an official support response visible to the customer. Admin or authorized Agent."""
    user = require_authenticated(actor)
    row = _fetch_ticket_raw(ticket_id)
    if not row:
        raise ValueError("Ticket not found.")
    if not can_respond_to_ticket(user, row):
        raise PermissionError("You are not authorized to respond to this ticket.")

    cleaned = (response_text or "").strip()
    if not cleaned:
        raise ValueError("Support response cannot be empty.")
    if len(cleaned) > 2000:
        raise ValueError("Support response must be 2000 characters or fewer.")

    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE tickets
            SET support_response = ?,
                first_response_at = COALESCE(first_response_at, CURRENT_TIMESTAMP),
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (cleaned, int(ticket_id)),
        )
        return cursor.rowcount > 0


def save_resolution_recommendations_for_user(
    actor: dict,
    ticket_id: int,
    recommendations_json: str,
) -> bool:
    """Persist AI resolution recommendations for a ticket. Admin or authorized Agent."""
    user = require_authenticated(actor)
    row = _fetch_ticket_raw(ticket_id)
    if not row:
        raise ValueError("Ticket not found.")
    if not can_respond_to_ticket(user, row):
        raise PermissionError("You are not authorized to update resolution recommendations for this ticket.")

    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE tickets
            SET resolution_recommendations = ?
            WHERE id = ?
            """,
            (recommendations_json or "", int(ticket_id)),
        )
        return cursor.rowcount > 0


def _delete_ticket_row(ticket_id: int) -> bool:
    with get_connection() as conn:
        cursor = conn.execute(
            "DELETE FROM tickets WHERE id = ?",
            (int(ticket_id),),
        )
        return cursor.rowcount > 0


def _count_duplicate_ticket_rows(by_complaint_only: bool = False) -> int:
    group_cols = (
        "LOWER(TRIM(complaint))"
        if by_complaint_only
        else "LOWER(TRIM(customer_name)), LOWER(TRIM(complaint))"
    )
    with get_connection() as conn:
        row = conn.execute(f"""
            SELECT COUNT(*) FROM tickets
            WHERE id NOT IN (
                SELECT MAX(id)
                FROM tickets
                GROUP BY {group_cols}
            )
        """).fetchone()
        return int(row[0]) if row else 0


def _remove_duplicate_ticket_rows(by_complaint_only: bool = False) -> int:
    group_cols = (
        "LOWER(TRIM(complaint))"
        if by_complaint_only
        else "LOWER(TRIM(customer_name)), LOWER(TRIM(complaint))"
    )
    with get_connection() as conn:
        cursor = conn.execute(f"""
            DELETE FROM tickets
            WHERE id NOT IN (
                SELECT MAX(id)
                FROM tickets
                GROUP BY {group_cols}
            )
        """)
        return cursor.rowcount


def delete_ticket_for_user(actor: dict, ticket_id: int) -> bool:
    """Delete a ticket. Admin only."""
    user = require_authenticated(actor)
    if not can_delete_ticket(user):
        raise PermissionError("Only administrators can delete tickets.")
    return _delete_ticket_row(int(ticket_id))


def count_duplicate_tickets_for_user(actor: dict, by_complaint_only: bool = False) -> int:
    """Count duplicate tickets. Admin only."""
    user = require_authenticated(actor)
    if not can_delete_ticket(user):
        raise PermissionError("Only administrators can inspect duplicate ticket cleanup counts.")
    return _count_duplicate_ticket_rows(by_complaint_only=by_complaint_only)


def remove_duplicate_tickets_for_user(actor: dict, by_complaint_only=False) -> int:
    """Remove duplicate tickets. Admin only."""
    user = require_authenticated(actor)
    if not can_delete_ticket(user):
        raise PermissionError("Only administrators can remove duplicate tickets.")
    return _remove_duplicate_ticket_rows(by_complaint_only=by_complaint_only)


def get_tickets(actor: dict):
    """Retrieve tickets scoped strictly by the authenticated user's role."""
    return get_tickets_for_user(actor)


def update_status(actor: dict, ticket_id, status):
    """Update ticket status after verifying role & ticket access."""
    return update_status_for_user(actor, int(ticket_id), status)


def update_department(actor: dict, ticket_id, department):
    """Update assigned department after verifying admin authorization."""
    user = require_authenticated(actor)
    if not can_assign_ticket(user):
        raise PermissionError("Only administrators can update ticket department.")
    row = _fetch_ticket_raw(int(ticket_id))
    if not row:
        raise ValueError("Ticket not found.")
    return assign_ticket_for_user(user, int(ticket_id), department, row[13])


def delete_ticket(actor: dict, ticket_id):
    """Delete a ticket by its ID. Admin only."""
    return delete_ticket_for_user(actor, int(ticket_id))


def find_duplicate_ticket(actor: dict, name, complaint):
    """Find an existing duplicate ticket within the user's authorized scope."""
    return find_duplicate_ticket_for_user(actor, name, complaint)


def count_duplicate_tickets(actor: dict, by_complaint_only=False):
    """Count duplicate tickets. Admin only."""
    return count_duplicate_tickets_for_user(actor, by_complaint_only=by_complaint_only)


def remove_duplicate_tickets(actor: dict, by_complaint_only=False):
    """Delete duplicate tickets, keeping the newest entry per group. Admin only."""
    return remove_duplicate_tickets_for_user(actor, by_complaint_only=by_complaint_only)


def parse_utc_timestamp(ts_value):
    """Parse a stored SQLite/ISO timestamp into a timezone-aware UTC datetime."""
    if ts_value is None or ts_value == "":
        return None
    if isinstance(ts_value, datetime):
        if ts_value.tzinfo is None:
            return ts_value.replace(tzinfo=timezone.utc)
        return ts_value.astimezone(timezone.utc)

    raw = str(ts_value).strip()
    if not raw or raw.lower() in ("nat", "none", "null"):
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"

    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def format_duration_compact(seconds: float) -> str:
    """Format a duration in seconds into a concise human-readable string."""
    total_sec = abs(int(round(seconds)))
    if total_sec < 60:
        return "<1m"
    total_mins = total_sec // 60
    days, rem_mins = divmod(total_mins, 1440)
    hours, mins = divmod(rem_mins, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if mins and not days:
        parts.append(f"{mins}m")
    return " ".join(parts) if parts else "0m"


def get_sla_policies() -> dict:
    """Return configured SLA response/resolution targets keyed by priority."""
    policies = {
        prio: {
            "priority": prio,
            "first_response_minutes": resp_min,
            "resolution_minutes": res_min,
            "updated_at": None,
        }
        for prio, (resp_min, res_min) in DEFAULT_SLA_POLICIES.items()
    }
    try:
        with get_connection() as conn:
            rows = conn.execute(
                """
                SELECT priority, first_response_minutes, resolution_minutes, updated_at
                FROM sla_policies
                """
            ).fetchall()
        for prio, resp_min, res_min, updated_at in rows:
            if prio in policies:
                policies[prio] = {
                    "priority": prio,
                    "first_response_minutes": int(resp_min),
                    "resolution_minutes": int(res_min),
                    "updated_at": updated_at,
                }
    except sqlite3.Error:
        pass
    return policies


def update_sla_policy_for_user(
    actor: dict,
    priority: str,
    first_response_minutes: int,
    resolution_minutes: int,
) -> bool:
    """Update SLA response and resolution targets for a priority level. Admin only."""
    admin = require_admin(actor)
    if priority not in SLA_PRIORITIES:
        raise ValueError(f"Priority must be one of: {', '.join(SLA_PRIORITIES)}.")

    try:
        resp_val = int(first_response_minutes)
        res_val = int(resolution_minutes)
    except (TypeError, ValueError):
        raise ValueError("SLA targets must be whole numbers of minutes.")

    if resp_val < 1 or resp_val > 43200:
        raise ValueError("First response target must be between 1 minute and 30 days (43,200 minutes).")
    if res_val < resp_val or res_val > 43200:
        raise ValueError("Resolution target must be greater than or equal to first response target (max 30 days).")

    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO sla_policies (priority, first_response_minutes, resolution_minutes, updated_at, updated_by)
            VALUES (?, ?, ?, CURRENT_TIMESTAMP, ?)
            ON CONFLICT(priority) DO UPDATE SET
                first_response_minutes = excluded.first_response_minutes,
                resolution_minutes = excluded.resolution_minutes,
                updated_at = CURRENT_TIMESTAMP,
                updated_by = excluded.updated_by
            """,
            (priority, resp_val, res_val, int(admin["id"])),
        )
    return True


def _normalize_priority_for_sla(priority: str) -> str:
    clean = (priority or "").strip().title()
    return clean if clean in DEFAULT_SLA_POLICIES else "Medium"


def _approaching_window_seconds(target_minutes: int) -> float:
    target_sec = max(60.0, float(target_minutes) * 60.0)
    return max(180.0, target_sec * APPROACHING_RATIO)


def evaluate_ticket_sla(
    ticket: dict,
    policies: dict | None = None,
    now_utc: datetime | None = None,
) -> dict:
    """Compute UTC-aware response/resolution SLA statuses, remaining time, and escalation flags."""
    active_policies = policies or get_sla_policies()
    now_dt = parse_utc_timestamp(now_utc) if now_utc is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)

    prio = _normalize_priority_for_sla(ticket.get("priority"))
    policy = active_policies.get(prio) or {
        "first_response_minutes": DEFAULT_SLA_POLICIES[prio][0],
        "resolution_minutes": DEFAULT_SLA_POLICIES[prio][1],
    }
    resp_target_min = int(policy["first_response_minutes"])
    res_target_min = int(policy["resolution_minutes"])

    created_dt = parse_utc_timestamp(ticket.get("created_at"))
    first_resp_dt = parse_utc_timestamp(ticket.get("first_response_at"))
    resolved_dt = parse_utc_timestamp(ticket.get("resolved_at"))
    status = str(ticket.get("status") or "Open").strip()
    is_resolved = status == "Resolved"

    if created_dt is None:
        return {
            "priority": prio,
            "response_target_minutes": resp_target_min,
            "resolution_target_minutes": res_target_min,
            "response_due_at": None,
            "resolution_due_at": None,
            "response_status": "Unknown",
            "resolution_status": "Unknown",
            "overall_status": "On Track" if not is_resolved else "Met",
            "active_stage": "Resolved" if is_resolved else "Resolution",
            "remaining_seconds": None,
            "remaining_label": "—" if is_resolved else "Pending timestamp",
            "response_remaining_label": "—",
            "resolution_remaining_label": "—",
            "needs_escalation": False,
            "is_overdue": False,
            "is_approaching": False,
            "response_met": None,
            "resolution_met": None,
        }

    resp_due = created_dt + timedelta(minutes=resp_target_min)
    res_due = created_dt + timedelta(minutes=res_target_min)
    resp_warn_sec = _approaching_window_seconds(resp_target_min)
    res_warn_sec = _approaching_window_seconds(res_target_min)

    # First Response SLA evaluation
    if first_resp_dt is not None:
        resp_delta = (first_resp_dt - created_dt).total_seconds()
        response_met = first_resp_dt <= resp_due
        response_status = "Met" if response_met else "Breached"
        response_rem_sec = (resp_due - first_resp_dt).total_seconds()
        response_label = (
            f"Met ({format_duration_compact(resp_delta)})"
            if response_met
            else f"Late by {format_duration_compact(abs(response_rem_sec))}"
        )
    elif is_resolved:
        # Ticket resolved before a separate written response was logged
        eval_end = resolved_dt or now_dt
        response_met = eval_end <= resp_due
        response_status = "Met" if response_met else "Breached"
        response_rem_sec = (resp_due - eval_end).total_seconds()
        response_label = (
            "Resolved in window"
            if response_met
            else f"No reply before breach (-{format_duration_compact(abs(response_rem_sec))})"
        )
    else:
        response_met = None
        response_rem_sec = (resp_due - now_dt).total_seconds()
        if response_rem_sec <= 0:
            response_status = "Overdue"
            response_label = f"Overdue by {format_duration_compact(abs(response_rem_sec))}"
        elif response_rem_sec <= resp_warn_sec:
            response_status = "Approaching"
            response_label = f"{format_duration_compact(response_rem_sec)} left"
        else:
            response_status = "On Track"
            response_label = f"{format_duration_compact(response_rem_sec)} left"

    # Resolution SLA evaluation
    if is_resolved:
        eval_res = resolved_dt or now_dt
        res_elapsed = (eval_res - created_dt).total_seconds()
        resolution_met = eval_res <= res_due
        resolution_status = "Met" if resolution_met else "Breached"
        resolution_rem_sec = (res_due - eval_res).total_seconds()
        resolution_label = (
            f"Resolved in {format_duration_compact(res_elapsed)}"
            if resolution_met
            else f"Breached by {format_duration_compact(abs(resolution_rem_sec))}"
        )
    else:
        resolution_met = None
        resolution_rem_sec = (res_due - now_dt).total_seconds()
        if resolution_rem_sec <= 0:
            resolution_status = "Overdue"
            resolution_label = f"Overdue by {format_duration_compact(abs(resolution_rem_sec))}"
        elif resolution_rem_sec <= res_warn_sec:
            resolution_status = "Approaching"
            resolution_label = f"{format_duration_compact(resolution_rem_sec)} left"
        else:
            resolution_status = "On Track"
            resolution_label = f"{format_duration_compact(resolution_rem_sec)} left"

    # Combined ticket SLA health & escalation
    if is_resolved:
        if resolution_status == "Breached" or response_status == "Breached":
            overall_status = "Breached"
        else:
            overall_status = "Met"
        active_stage = "Resolved"
        remaining_seconds = None
        remaining_label = resolution_label
        is_overdue = False
        is_approaching = False
        needs_escalation = False
    else:
        # For active tickets, track the tightest active deadline (first response if unresponded, else resolution)
        if first_resp_dt is None:
            if response_rem_sec <= resolution_rem_sec:
                active_stage = "First Response"
                remaining_seconds = response_rem_sec
                remaining_label = f"Resp: {response_label}"
            else:
                active_stage = "Resolution"
                remaining_seconds = resolution_rem_sec
                remaining_label = f"Res: {resolution_label}"
        else:
            active_stage = "Resolution"
            remaining_seconds = resolution_rem_sec
            remaining_label = f"Res: {resolution_label}"

        if resolution_status == "Overdue" or response_status == "Overdue":
            overall_status = "Overdue"
            is_overdue = True
            is_approaching = False
        elif resolution_status == "Approaching" or response_status == "Approaching":
            overall_status = "Approaching"
            is_overdue = False
            is_approaching = True
        else:
            overall_status = "On Track"
            is_overdue = False
            is_approaching = False

        needs_escalation = is_overdue and prio in ESCALATION_PRIORITIES

    return {
        "priority": prio,
        "response_target_minutes": resp_target_min,
        "resolution_target_minutes": res_target_min,
        "response_due_at": resp_due,
        "resolution_due_at": res_due,
        "response_status": response_status,
        "resolution_status": resolution_status,
        "overall_status": overall_status,
        "active_stage": active_stage,
        "remaining_seconds": remaining_seconds,
        "remaining_label": remaining_label,
        "response_remaining_label": response_label,
        "resolution_remaining_label": resolution_label,
        "needs_escalation": needs_escalation,
        "is_overdue": is_overdue,
        "is_approaching": is_approaching,
        "response_met": response_met,
        "resolution_met": resolution_met,
    }


def sync_sla_escalations() -> int:
    """Persist escalation flags for overdue active Critical/High tickets without altering ticket statuses."""
    policies = get_sla_policies()
    now_dt = datetime.now(timezone.utc)
    updated_count = 0

    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, priority, status, created_at, first_response_at, resolved_at, COALESCE(escalated, 0)
            FROM tickets
            WHERE status != 'Resolved'
              AND priority IN ('Critical', 'High')
            """
        ).fetchall()
        for tid, prio, status, created_at, first_resp_at, resolved_at, esc_flag in rows:
            info = evaluate_ticket_sla(
                {
                    "id": tid,
                    "priority": prio,
                    "status": status,
                    "created_at": created_at,
                    "first_response_at": first_resp_at,
                    "resolved_at": resolved_at,
                    "escalated": esc_flag,
                },
                policies=policies,
                now_utc=now_dt,
            )
            desired = 1 if info["needs_escalation"] else 0
            if int(esc_flag or 0) != desired:
                conn.execute(
                    "UPDATE tickets SET escalated = ? WHERE id = ?",
                    (desired, int(tid)),
                )
                updated_count += 1
    return updated_count


def compute_sla_analytics(
    tickets: list,
    policies: dict | None = None,
    now_utc: datetime | None = None,
) -> dict:
    """Aggregate SLA compliance, overdue/approaching counts, and priority breakdowns."""
    active_policies = policies or get_sla_policies()
    now_dt = parse_utc_timestamp(now_utc) if now_utc is not None else datetime.now(timezone.utc)

    total = len(tickets)
    active_count = 0
    resolved_count = 0
    compliant_count = 0
    overdue_active = 0
    approaching_active = 0
    escalation_count = 0

    resp_eval = 0
    resp_met = 0
    res_eval = 0
    res_met = 0

    prio_buckets = {
        p: {
            "Priority": p,
            "Total": 0,
            "Active": 0,
            "On Track": 0,
            "Approaching": 0,
            "Overdue": 0,
            "Escalated": 0,
            "Compliant": 0,
        }
        for p in SLA_PRIORITIES
    }

    for ticket in tickets:
        sla = evaluate_ticket_sla(ticket, policies=active_policies, now_utc=now_dt)
        prio = sla["priority"]
        bucket = prio_buckets.get(prio, prio_buckets["Medium"])
        bucket["Total"] += 1

        is_resolved = str(ticket.get("status") or "") == "Resolved"
        if is_resolved:
            resolved_count += 1
        else:
            active_count += 1
            bucket["Active"] += 1

        overall = sla["overall_status"]
        if overall in ("Met", "On Track", "Approaching"):
            compliant_count += 1
            bucket["Compliant"] += 1
        if overall == "On Track":
            bucket["On Track"] += 1
        elif overall == "Approaching":
            approaching_active += 1
            bucket["Approaching"] += 1
        elif overall == "Overdue":
            overdue_active += 1
            bucket["Overdue"] += 1

        if sla["needs_escalation"]:
            escalation_count += 1
            bucket["Escalated"] += 1

        # Response SLA compliance counts any ticket that was responded to OR already passed its response due time
        if sla["response_met"] is True:
            resp_eval += 1
            resp_met += 1
        elif sla["response_met"] is False or sla["response_status"] == "Overdue":
            resp_eval += 1

        # Resolution SLA compliance counts any resolved ticket OR active ticket past resolution due time
        if sla["resolution_met"] is True:
            res_eval += 1
            res_met += 1
        elif sla["resolution_met"] is False or sla["resolution_status"] == "Overdue":
            res_eval += 1

    by_priority = []
    for prio in SLA_PRIORITIES:
        b = prio_buckets[prio]
        pol = active_policies.get(prio, {})
        resp_m = int(pol.get("first_response_minutes", DEFAULT_SLA_POLICIES[prio][0]))
        res_m = int(pol.get("resolution_minutes", DEFAULT_SLA_POLICIES[prio][1]))
        comp_pct = round((b["Compliant"] / b["Total"]) * 100) if b["Total"] else 100
        by_priority.append(
            {
                "Priority": prio,
                "Target (Resp / Res)": f"{format_duration_compact(resp_m * 60)} / {format_duration_compact(res_m * 60)}",
                "Total": b["Total"],
                "Active": b["Active"],
                "Approaching": b["Approaching"],
                "Overdue": b["Overdue"],
                "Escalated": b["Escalated"],
                "Compliance %": f"{comp_pct}%" if b["Total"] else "—",
            }
        )

    return {
        "total_tickets": total,
        "active_tickets": active_count,
        "resolved_tickets": resolved_count,
        "compliant_count": compliant_count,
        "compliance_rate": round((compliant_count / total) * 100) if total else 100,
        "first_response_met": resp_met,
        "first_response_evaluated": resp_eval,
        "first_response_rate": round((resp_met / resp_eval) * 100) if resp_eval else 100,
        "resolution_met": res_met,
        "resolution_evaluated": res_eval,
        "resolution_rate": round((res_met / res_eval) * 100) if res_eval else 100,
        "overdue_active": overdue_active,
        "approaching_active": approaching_active,
        "escalation_count": escalation_count,
        "by_priority": by_priority,
    }


def get_tickets_for_complaint_intelligence(actor: dict) -> list:
    """Read-only fetch of existing complaints for Admin Complaint Intelligence analysis."""
    require_admin(actor)
    with get_connection() as conn:
        rows = conn.execute(
            f"{_TICKET_SELECT_SQL} ORDER BY t.id DESC"
        ).fetchall()
    return [
        {
            "id": int(r[0]),
            "customer_name": str(r[1] or ""),
            "complaint": str(r[2] or ""),
            "category": str(r[3] or "General Enquiry"),
            "priority": str(r[4] or "Medium"),
            "sentiment": str(r[5] or "Neutral"),
            "summary": str(r[6] or r[2] or ""),
            "status": str(r[8] or "Open"),
            "created_at": r[9],
            "department": str(r[10] or _default_department_for_category(r[3])),
            "customer_id": r[12],
            "assigned_agent_name": str(r[16] or ""),
        }
        for r in rows
    ]


def compute_tickets_fingerprint(tickets: list) -> str:
    """Compute a stable SHA-256 fingerprint over complaint content and attributes."""
    canonical = [
        {
            "id": int(t.get("id") or 0),
            "customer_id": t.get("customer_id"),
            "customer_name": (t.get("customer_name") or "").strip().lower(),
            "complaint": (t.get("complaint") or "").strip(),
            "category": (t.get("category") or "").strip(),
            "priority": (t.get("priority") or "").strip(),
            "sentiment": (t.get("sentiment") or "").strip(),
            "status": (t.get("status") or "").strip(),
            "department": (t.get("department") or "").strip(),
        }
        for t in sorted(tickets, key=lambda x: int(x.get("id") or 0))
    ]
    serialized = json.dumps(canonical, sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def get_cached_complaint_intelligence(
    actor: dict,
    fingerprint: str,
    cache_key: str | None = None,
) -> dict | None:
    """
    Return cached AI Semantic Clustering analysis matching the current dataset fingerprint.
    Legacy or fallback entries (non-AI mode) are ignored without deleting historical cache rows.
    """
    require_admin(actor)
    if not fingerprint:
        return None
    with get_connection() as conn:
        if cache_key:
            rows = conn.execute(
                """
                SELECT payload_json, generated_at, ticket_count
                FROM complaint_intelligence_cache
                WHERE cache_key = ? AND ticket_fingerprint = ?
                ORDER BY generated_at DESC
                """,
                (cache_key, fingerprint),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT payload_json, generated_at, ticket_count
                FROM complaint_intelligence_cache
                WHERE ticket_fingerprint = ?
                ORDER BY generated_at DESC
                """,
                (fingerprint,),
            ).fetchall()

    for row in rows:
        try:
            payload = json.loads(row[0])
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        # Only reuse verified AI Semantic Clustering results; ignore stale fallback cache rows
        if payload.get("analysis_mode") != "AI Semantic Clustering":
            continue
        payload["generated_at"] = row[1]
        payload["cached"] = True
        payload["ticket_count"] = int(row[2])
        return payload
    return None


def save_complaint_intelligence_cache(
    actor: dict,
    fingerprint: str,
    ticket_count: int,
    payload: dict,
    cache_key: str | None = None,
) -> bool:
    """Persist successful AI Semantic Clustering results without overwriting history with fallbacks."""
    admin = require_admin(actor)
    if not isinstance(payload, dict) or payload.get("analysis_mode") != "AI Semantic Clustering":
        return False

    effective_key = cache_key or f"ai_{fingerprint[:24]}"
    clean_payload = {
        k: v
        for k, v in payload.items()
        if k not in ("cached", "generated_at")
    }
    serialized = json.dumps(clean_payload, ensure_ascii=True)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO complaint_intelligence_cache (
                cache_key, ticket_fingerprint, ticket_count, payload_json, generated_at, generated_by
            )
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                ticket_fingerprint = excluded.ticket_fingerprint,
                ticket_count = excluded.ticket_count,
                payload_json = excluded.payload_json,
                generated_at = CURRENT_TIMESTAMP,
                generated_by = excluded.generated_by
            """,
            (effective_key, fingerprint, int(ticket_count), serialized, int(admin["id"])),
        )
    return True
