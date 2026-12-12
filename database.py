
import sqlite3

DB_NAME = "resolveai.db"


def get_connection():
    """Create a connection to the SQLite database."""
    return sqlite3.connect(DB_NAME)


def create_table():
    """Create the tickets table if it does not already exist."""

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
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)


def add_ticket(name, complaint, analysis):
    """Save a new customer complaint."""

    with get_connection() as conn:
        cursor = conn.execute("""
            INSERT INTO tickets (
                customer_name,
                complaint,
                category,
                priority,
                sentiment,
                summary,
                suggested_reply
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            name,
            complaint,
            analysis["category"],
            analysis["priority"],
            analysis["sentiment"],
            analysis["summary"],
            analysis["reply"]
        ))

        return cursor.lastrowid


def get_tickets():
    """Retrieve all complaints, newest first."""

    with get_connection() as conn:
        cursor = conn.execute("""
            SELECT * FROM tickets
            ORDER BY id DESC
        """)

        return cursor.fetchall()


def update_status(ticket_id, status):
    """Update the status of an existing complaint."""

    allowed_statuses = ["Open", "In Progress", "Resolved"]

    if status not in allowed_statuses:
        raise ValueError("Invalid ticket status")

    with get_connection() as conn:
        cursor = conn.execute("""
            UPDATE tickets
            SET status = ?
            WHERE id = ?
        """, (status, ticket_id))

        return cursor.rowcount > 0
