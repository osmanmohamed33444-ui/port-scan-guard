"""Fight back: blocks confirmed attackers for a limited time. Role B.

main.py connects alerts.publish to db.save_incident and then to on_incident,
so every time an incident starts or changes, on_incident decides whether to
block. It blocks only when all of these hold (CLAUDE.md, safety rules):
- the mode is "fight"
- the incident is confirmed (strong evidence and a named attacker, Role A)
- attacker_ip is a real IPv4 address, so never "unknown"
- attacker_ip is not one of the incident's decoys
- attacker_ip is not in admin_ips, fight_back.allowlist or protected_ip
- the address is not blocked already (by this or another incident), so a
  block is never extended
- if this incident was blocked before (see may_block_again):
  - one successful automatic block per incident, ever: once its block was
    made, the incident is never blocked again. Its block expiring, an admin
    pressing Unblock, leaving Fight back, or a restart does not allow another
    automatic block for that same incident.
  - a block that failed (removed_reason BLOCK_FAILED) may be tried again,
    but only after new activity: the incident's last_seen is later than the
    failure.
  - a new, separate confirmed incident is eligible on its own.

A block lasts fight_back.block_minutes. The kernel removes it by itself when
the time is up (firewall.py), even if this program has stopped; the database
keeps the block's row for the dashboard and the history.

Two threads call this file: the capture thread (on_incident) and the request
thread (unblock, clear_all, and modes.set_mode). They all take `lock`, so each
runs alone. modes.set_mode holds it for a whole switch out of Fight back, so
no block can be added while the blocks are being ended. It is an RLock, so
clear_all() can take it again inside that switch.
"""
import ipaddress
import math
import threading
import time
import sqlite3

import db
import firewall
import modes
from models import Incident






# Synchronize the detection and request threads
lock = threading.RLock()

# Reason recorded when an admin manually removes a block
UNBLOCKED_BY_ADMIN = "unblocked by admin"
BLOCK_FAILED = "block failed"

# IP addresses that must never be blocked
_never_block: set[str] = set()

# Default block duration: 10 minutes
_block_seconds = 600







def configure(config: dict) -> None:
    global _never_block, _block_seconds

    fight_back = config["fight_back"]

    # Combine all IP addresses that must never be blocked
    _never_block = (
        {str(ip) for ip in config["admin_ips"]}
        | {str(ip) for ip in fight_back.get("allowlist") or []}
        | {str(config["protected_ip"])}
    )

    # Convert block duration from minutes to seconds
    _block_seconds = int(fight_back["block_minutes"] * 60)





def _clock(t: float) -> str:
    # Convert timestamp to readable local time
    return time.strftime("%H:%M:%S", time.localtime(t))




def _is_ipv4(text: str) -> bool:
    try:
        # Validate the IPv4 address
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False







def _refusal(incident: Incident) -> str | None:
    ip = incident.attacker_ip

    # Reject invalid or unknown IPv4 addresses
    if not _is_ipv4(ip):
        return f"no real attacker address ({ip!r})"

    # Never block decoy addresses
    if ip in incident.decoy_ips:
        return f"{ip} is one of the decoy addresses"

    # Never block protected or trusted addresses
    if ip in _never_block:
        return f"{ip} is allowlisted"

    # No reason to refuse
    return None







def may_block_again(incident: Incident, last: dict | None) -> bool:
    """Allow only one successful block per incident."""
    if last is None:
        return True

    # Retry a failed block only after new activity.
    if last["removed_reason"] == BLOCK_FAILED:
        return incident.last_seen > last["removed"]

    # Never block the same incident again after a successful block.
    return False






def on_incident(incident: Incident, now: float | None = None) -> None:

    # Prevent database errors from stopping the detector
    try:
        _on_incident(incident, now)

    except sqlite3.Error as error:
        print(
            f"Fight back: database error, "
            f"incident {incident.id[:8]} not handled: {error}",
            flush=True
        )


def _on_incident(incident: Incident, now: float | None) -> None:

    # Prevent concurrent blocking, unblocking and mode changes
    with lock:

        # Only handle confirmed incidents in Fight mode
        if modes.current() != "fight" or not incident.confirmed:
            return

        now = time.time() if now is None else now

        # Retrieve the incident's latest block
        last = db.last_block(incident.id)

        # Do not extend an active block
        if last is not None and last["removed"] is None and last["expires"] > now:
            return

        # Check whether blocking again is permitted
        if not may_block_again(incident, last):
            return

        # Check whether the address is safe to block
        reason = _refusal(incident)

        if reason is not None:
            db.set_action(incident.id, f"not blocked: {reason}")
            return

        ip = incident.attacker_ip

        # Avoid duplicate blocks for the same IP across incidents
        for block in db.active_blocks(now):
            if block["ip"] == ip:
                db.set_action(
                    incident.id,
                    f"not blocked again: {ip} is already blocked "
                    f"until {_clock(block['expires'])}"
                )
                return

        # Calculate the block expiration time
        expires = now + _block_seconds

        # Save the block before applying it to the firewall
        # If the database fails, no actual block is created
        db.add_block(ip, incident.id, now, expires)

        try:
            # Apply the block in the firewall
            firewall.block(ip, _block_seconds)

        except firewall.FirewallError as error:

            # Mark the failed block as ended in the database
            db.remove_block(ip, BLOCK_FAILED, now)

            # Display the failure in the dashboard
            db.set_action(incident.id, f"block failed: {error}")
            return

        # Display the successful block in the dashboard
        db.set_action(
            incident.id,
            f"blocked until {_clock(expires)}"
        )







def _end_blocks(ip: str, reason: str, now: float) -> None:

    # Update the incident action displayed in the dashboard
    for block in db.active_blocks(now):
        if block["ip"] == ip and block["incident_id"]:
            db.set_action(
                block["incident_id"],
                f"blocked until {_clock(block['expires'])}; "
                f"ended at {_clock(now)}: {reason}"
            )

    # Mark the active block as removed
    db.remove_block(ip, reason, now)








def unblock(ip: str, now: float | None = None) -> str:

    # Validate the IP address
    if not _is_ipv4(ip):
        raise ValueError(f"not an IPv4 address: {ip!r}")

    with lock:
        now = time.time() if now is None else now

        # Check whether the IP is currently blocked
        was_blocked = any(
            block["ip"] == ip for block in db.active_blocks(now)
        )

        # Remove the block from the firewall
        firewall.unblock(ip)

        # Update the database and dashboard
        _end_blocks(ip, UNBLOCKED_BY_ADMIN, now)

    return f"unblocked {ip}" if was_blocked else f"{ip} was not blocked"








def clear_all(reason: str, now: float | None = None) -> None:

    with lock:
        now = time.time() if now is None else now

        # Get all unique IPs with active blocks
        for ip in {block["ip"] for block in db.active_blocks(now)}:

            # Remove the block from the firewall
            firewall.unblock(ip)

            # Update the database and dashboard
            _end_blocks(ip, reason, now)







def restore(mode: str, now: float | None = None) -> None:

    # Prevent concurrent changes to blocks and modes
    with lock:
        now = time.time() if now is None else now

        # Retrieve all active blocks from the database
        for block in db.active_blocks(now):

            # Do not restore blocks for currently protected addresses
            if block["ip"] in _never_block:
                _end_blocks(
                    block["ip"],
                    "program restarted: the address is now allowlisted",
                    now
                )

            # Restore blocks only in Fight mode
            elif mode == "fight":

                # Restore only the remaining block duration
                firewall.block(
                    block["ip"],
                    max(1, math.ceil(block["expires"] - now))
                )

            # End saved blocks when starting outside Fight mode
            else:
                _end_blocks(
                    block["ip"],
                    "program restarted outside Fight back mode",
                    now
                )
