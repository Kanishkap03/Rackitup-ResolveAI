"""Authentication, password hashing, input validation, and RBAC helpers for ResolveAI."""

import hashlib
import hmac
import re
import secrets

VALID_ROLES = ("admin", "agent", "customer")
ALLOWED_THEMES = ("Light Mode", "Dark Mode", "System Default")
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
PHONE_PATTERN = re.compile(r"^[0-9+\-() ]{0,30}$")


def normalize_email(email: str) -> str:
    """Normalize and validate an email address."""
    cleaned = (email or "").strip().lower()
    if not cleaned or len(cleaned) > 160 or not EMAIL_PATTERN.match(cleaned):
        raise ValueError("Please enter a valid email address.")
    return cleaned


def validate_full_name(full_name: str) -> str:
    """Validate and normalize a user's display name."""
    cleaned = (full_name or "").strip()
    if len(cleaned) < 2 or len(cleaned) > 80:
        raise ValueError("Full name must be between 2 and 80 characters.")
    return cleaned


def validate_password(password: str) -> str:
    """Enforce baseline password strength without truncating or mutating input."""
    if not isinstance(password, str) or len(password) < 8 or len(password) > 128:
        raise ValueError("Password must be between 8 and 128 characters.")
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        raise ValueError("Password must include at least one letter and one number.")
    return password


def validate_phone(phone: str) -> str:
    """Validate optional contact phone string."""
    cleaned = (phone or "").strip()
    if len(cleaned) > 30 or not PHONE_PATTERN.match(cleaned):
        raise ValueError("Phone number must be 30 characters or fewer and contain only digits, spaces, +, -, or parentheses.")
    return cleaned


def validate_job_title(job_title: str) -> str:
    """Validate optional job title / profile note."""
    cleaned = (job_title or "").strip()
    if len(cleaned) > 80:
        raise ValueError("Title must be 80 characters or fewer.")
    return cleaned


def hash_password(password: str) -> str:
    """Hash a password using per-user random salt and scrypt."""
    validate_password(password)
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    if not password or not stored_hash or not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 3 or parts[0] != "scrypt":
        return False
    try:
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except ValueError:
        return False

    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=16384,
        r=8,
        p=1,
        dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


def require_authenticated(actor: dict | None) -> dict:
    """Ensure the acting user is authenticated, active, and has a valid role."""
    if not actor or not isinstance(actor, dict):
        raise PermissionError("Authentication is required.")
    if not actor.get("is_active"):
        raise PermissionError("Your account is deactivated. Contact an administrator.")
    role = actor.get("role")
    if role not in VALID_ROLES:
        raise PermissionError("Invalid user role.")
    return actor


def require_admin(actor: dict | None) -> dict:
    """Require an active Admin user."""
    user = require_authenticated(actor)
    if user["role"] != "admin":
        raise PermissionError("Administrator access is required for this action.")
    return user


def can_view_ticket(actor: dict | None, ticket_row: dict | tuple) -> bool:
    """Check whether the user is authorized to view a specific ticket."""
    user = require_authenticated(actor)
    role = user["role"]
    if role == "admin":
        return True

    if isinstance(ticket_row, dict):
        customer_id = ticket_row.get("customer_id")
        assigned_agent_id = ticket_row.get("assigned_agent_id")
        department = ticket_row.get("department")
    else:
        # Tuple layout from tickets table: customer_id at index 12, assigned_agent_id at 13, department at 10
        department = ticket_row[10] if len(ticket_row) > 10 else ""
        customer_id = ticket_row[12] if len(ticket_row) > 12 else None
        assigned_agent_id = ticket_row[13] if len(ticket_row) > 13 else None

    if role == "agent":
        return (
            assigned_agent_id == user["id"]
            or (bool(user.get("department")) and department == user.get("department"))
        )
    if role == "customer":
        return customer_id is not None and customer_id == user["id"]
    return False


def can_update_status(actor: dict | None, ticket_row: dict | tuple) -> bool:
    """Admins and authorized Support Agents for the ticket can update ticket status."""
    user = require_authenticated(actor)
    if user["role"] == "admin":
        return True
    if user["role"] == "agent":
        return can_view_ticket(user, ticket_row)
    return False


def can_respond_to_ticket(actor: dict | None, ticket_row: dict | tuple) -> bool:
    """Admins and authorized Support Agents for the ticket can send official responses."""
    return can_update_status(actor, ticket_row)


def can_assign_ticket(actor: dict | None) -> bool:
    """Only Admins can reassign departments or assign tickets to support agents."""
    user = require_authenticated(actor)
    return user["role"] == "admin"


def can_manage_users(actor: dict | None) -> bool:
    """Only Admins can manage support agents and customers."""
    user = require_authenticated(actor)
    return user["role"] == "admin"


def can_view_analytics(actor: dict | None) -> bool:
    """Only Admins can view full workspace analytics and reports."""
    user = require_authenticated(actor)
    return user["role"] == "admin"


def can_view_complaint_intelligence(actor: dict | None) -> bool:
    """Only Admins can access business-wide Complaint Intelligence insights."""
    user = require_authenticated(actor)
    return user["role"] == "admin"


def can_delete_ticket(actor: dict | None) -> bool:
    """Only Admins can delete tickets or clean duplicates."""
    user = require_authenticated(actor)
    return user["role"] == "admin"


def generate_session_token() -> str:
    """Generate a cryptographically random opaque session token."""
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    """Hash a session token with SHA-256 before database storage or lookup."""
    if not raw_token or not isinstance(raw_token, str):
        return ""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
