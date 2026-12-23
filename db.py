"""SQLite storage for incidents, blocks and mode changes. Role B.

One file (config.yaml: database), so everything survives a restart. Two
programs use it: main.py writes incidents, blocks, mode changes and status,
and the dashboard reads them and writes requests. Every function opens its own short
connection, so the two never share one, and SQLite's file lock keeps them
from writing at the same moment.

Tables:
- incidents:    one row per Incident, saved again (updated) whenever it changes
- blocks:       Fight back blocks; a removed block keeps its row, with when and why
- mode_changes: every mode switch; the newest one is the current mode
- status:       one row per part ("detector", "firewall"): ok, message, and when
                it last reported, so the dashboard never shows a fake "OK"
- requests:     the dashboard's clicks (a mode switch, an Unblock, a Reset),
                waiting until main.py applies them and writes back the result
"""
import json
import sqlite3
import time
from contextlib import closing
from dataclasses import astuple, fields
from pathlib import Path

import yaml

from models import Incident






# Get the directory containing this module
HERE = Path(__file__).parent

# Load the database path from the project configuration
# Tests override PATH to use a temporary database
with open(HERE / "config.yaml") as f:
    PATH = HERE / yaml.safe_load(f)["database"]



# Get all field names from the shared Incident dataclass
FIELDS = [f.name for f in fields(Incident)]



# List fields that require JSON serialization for SQLite storage
LISTS = {"rules", "sample_ports", "decoy_ips"}



# Boolean fields that must be converted back from SQLite integers
BOOLS = {"confirmed", "spoofed"}



# Default mode before any mode change is recorded.
DEFAULT_MODE = "watch"



# Define the database structure
# Existing tables and their data are preserved across restarts
SCHEMA = """
-- Store detected incidents, one row per unique incident
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    attacker_ip TEXT,
    attacker_mac TEXT,
    target_ip TEXT,
    first_seen REAL,
    last_seen REAL,
    rules TEXT,
    scan_type TEXT,
    ports_tried INTEGER,
    sample_ports TEXT,
    severity TEXT,
    confirmed INTEGER,
    explanation TEXT,
    decoy_ips TEXT,
    spoofed INTEGER,
    action TEXT
);

-- Store active and historical firewall blocks
CREATE TABLE IF NOT EXISTS blocks (
    id INTEGER PRIMARY KEY,
    ip TEXT,
    incident_id TEXT,
    started REAL,
    expires REAL,
    removed REAL,
    removed_reason TEXT
);

-- Record the history of protection mode changes
CREATE TABLE IF NOT EXISTS mode_changes (
    id INTEGER PRIMARY KEY,
    time REAL,
    mode TEXT
);

-- Store the latest reported status of each system component
CREATE TABLE IF NOT EXISTS status (
    part TEXT PRIMARY KEY,
    ok INTEGER,
    message TEXT,
    updated REAL
);

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY, time REAL, kind TEXT, value TEXT,
    done REAL, ok INTEGER, result TEXT
);

"""








def _connect() -> sqlite3.Connection:
    """Open a database connection and ensure all tables exist"""

    # Create the database directory if it does not exist
    PATH.parent.mkdir(parents=True, exist_ok=True)

    # Open the database and wait up to 5 seconds if it is locked
    connection = sqlite3.connect(PATH, timeout=5)

    # Allow access to query results by column name
    connection.row_factory = sqlite3.Row

    # Initialize missing tables without modifying existing data
    connection.executescript(SCHEMA)

    return connection







def _write(sql: str, values: tuple = ()) -> int:
    """Execute a database write and return the last inserted row ID"""

    # Open a connection, commit on success, and roll back on failure
    # Automatically close the connection when finished
    with closing(_connect()) as connection, connection:

        # Execute the SQL statement using parameterized values
        return connection.execute(sql, values).lastrowid







def _read(sql: str, values: tuple = ()) -> list[sqlite3.Row]:
    """Execute a read query and return all matching rows"""

    # Open a connection and automatically close it when finished
    with closing(_connect()) as connection:

        # Execute the query and retrieve all matching rows
        return connection.execute(sql, values).fetchall()









# --- incidents ---

def save_incident(incident: Incident) -> None:
    """Insert a new incident or update an existing one by ID"""

    # Prepare incident values for SQLite storage
    values = []

    for name, value in zip(FIELDS, astuple(incident)):
        # Convert list fields to JSON strings
        if name in LISTS:
            value = json.dumps(value)

        values.append(value)

    values = tuple(values)

    # Build SQL assignments for updatable fields
    update_fields = []

    for name in FIELDS:
        # Keep the ID unchanged and handle action separately
        if name in ("id", "action"):
            continue

        update_fields.append(f"{name} = excluded.{name}")

    updates = ", ".join(update_fields)

    # Prepare column names and value placeholders
    columns = ", ".join(FIELDS)
    placeholders = ", ".join("?" * len(FIELDS))

    # Insert a new incident or update an existing incident
    # Preserve the existing action if the incoming action is NULL
    _write(
        f"INSERT INTO incidents ({columns}) "
        f"VALUES ({placeholders}) "
        f"ON CONFLICT(id) DO UPDATE SET {updates}, "
        f"action = COALESCE(excluded.action, incidents.action)",
        values
    )







def set_action(incident_id: str, action: str | None) -> None:
    """Update the recorded action for an existing incident"""

    # Update only the action field of the specified incident.
    _write(
        "UPDATE incidents SET action = ? WHERE id = ?",
        (action, incident_id)
    )









def incidents() -> list[Incident]:
    """Retrieve all incidents, most recently active first"""

    # Retrieve all incident rows, ordered by their last activity
    rows = _read("SELECT * FROM incidents ORDER BY last_seen DESC")

    # For each row, build a dictionary of field names and values
    # Use _from_row() to restore each value to its original Python type
    # Unpack the dictionary into the Incident constructor using **
    return [
        Incident(**{name: _from_row(name, row[name]) for name in FIELDS})
        for row in rows
    ]







def _from_row(name: str, value):
    """Restore a database value to its original Python type"""

    # Convert JSON strings back into Python lists
    if name in LISTS:
        return json.loads(value)

    # Convert SQLite integers (0 or 1) back into booleans
    if name in BOOLS:
        return bool(value)

    # Return all other values unchanged
    return value







# --- blocks (written by responder.py from B4 on) ---

def add_block(ip: str, incident_id: str | None,
              started: float, expires: float) -> int:
    """Record a new block and return its database ID"""

    # Store the blocked IP, related incident, and block duration
    return _write(
        "INSERT INTO blocks (ip, incident_id, started, expires) VALUES (?, ?, ?, ?)",
        (ip, incident_id, started, expires)
    )





def remove_block(ip: str, reason: str, when: float | None = None) -> None:
    """Record the early removal of active blocks."""

    # Determine the removal timestamp once.
    when = time.time() if when is None else when

    # Update only blocks that have not been removed or expired.
    # Preserve the history of naturally expired blocks.
    _write(
        "UPDATE blocks SET removed = ?, removed_reason = ? "
        "WHERE ip = ? AND removed IS NULL AND expires > ?",
        (when, reason, ip, when)
    )



def last_block(incident_id: str) -> dict | None:

    # Get the most recent block of this incident
    rows = _read(
        "SELECT * FROM blocks WHERE incident_id = ? "
        "ORDER BY id DESC LIMIT 1",
        (incident_id,)
    )

    return dict(rows[0]) if rows else None




def active_blocks(now: float | None = None) -> list[dict]:
    """Retrieve all active blocks, ordered by expiration time."""

    # Select blocks that were not removed and have not expired.
    rows = _read(
        "SELECT * FROM blocks "
        "WHERE removed IS NULL AND expires > ? "
        "ORDER BY expires",
        (time.time() if now is None else now,)
    )

    # Convert SQLite rows into Python dictionaries.
    return [dict(row) for row in rows]






# --- modes (written by modes.py from B4 on) ---

def add_mode_change(mode: str, when: float | None = None) -> None:
    """Record a mode change in the database"""

    # Store the new mode and the time of the change.
    _write(
        "INSERT INTO mode_changes (time, mode) VALUES (?, ?)",
        (time.time() if when is None else when, mode)
    )




def current_mode() -> str:
    """Retrieve the current system mode"""

    # Retrieve the most recently inserted mode change.
    rows = _read(
        "SELECT mode FROM mode_changes ORDER BY id DESC LIMIT 1"
    )

    # Return the latest mode or the default if no changes exist.
    return rows[0]["mode"] if rows else DEFAULT_MODE






# --- status of the running parts ---

def set_status(part: str, ok: bool, message: str,
               when: float | None = None) -> None:
    """Insert or update the latest health status of a component"""

    # Store one status row per component
    # If the component already exists, update its status and timestamp
    _write(
        "INSERT INTO status (part, ok, message, updated) VALUES (?, ?, ?, ?) "
        "ON CONFLICT(part) DO UPDATE SET ok = excluded.ok, "
        "message = excluded.message, updated = excluded.updated",
        (part, int(ok), message, time.time() if when is None else when)
    )





def status() -> dict[str, dict]:
    """Retrieve the latest health status of all components"""

    # Use component names as dictionary keys
    # Restore the stored integer status to a Python boolean
    return {
        row["part"]: {
            "ok": bool(row["ok"]),
            "message": row["message"],
            "updated": row["updated"]
        }
        for row in _read("SELECT * FROM status")
    }


# --- requests from the dashboard (B4) ---

REQUEST_KINDS = ("mode", "unblock", "reset")


def add_request(kind: str, value: str,
                when: float | None = None) -> int:

    # Validate the request type
    if kind not in REQUEST_KINDS:
        raise ValueError(f"unknown request kind {kind!r}")

    # Save the request and return its ID
    return _write(
        "INSERT INTO requests (time, kind, value) VALUES (?, ?, ?)",
        (time.time() if when is None else when, kind, value)
    )


def pending_requests() -> list[dict]:
    # Get all unhandled requests, oldest first
    return [
        dict(row) for row in _read(
            "SELECT * FROM requests "
            "WHERE done IS NULL ORDER BY id"
        )
    ]



def finish_request(request_id: int, ok: bool,
                   result: str, when: float | None = None) -> None:

    # Update the request with its execution result
    _write(
        "UPDATE requests SET done = ?, ok = ?, result = ? WHERE id = ?",
        (time.time() if when is None else when,
         int(ok), result, request_id)
    )




def cancel_requests(reason: str,
                    when: float | None = None) -> None:

    # Cancel all pending requests
    _write(
        "UPDATE requests SET done = ?, ok = 0, result = ? WHERE done IS NULL",
        (time.time() if when is None else when, reason)
    )



def recent_requests(limit: int = 5) -> list[dict]:

    # Return the most recent requests, newest first
    return [
        dict(row) for row in _read(
            "SELECT * FROM requests ORDER BY id DESC LIMIT ?",
            (limit,)
        )
    ]