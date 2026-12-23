"""The current mode (watch, hide or fight) and the mode switch. Role B.

Each mode includes the one before it (docs/work-plan.md):
- watch: detection only; the firewall changes nobody's traffic
- hide:  watch, plus SSH answers like an unused port unless the sender knocked
- fight: hide, plus responder.py blocks confirmed attackers

Who uses this file:
- rules.py calls current() on every packet (connection point, CLAUDE.md), so
  the mode is kept in memory here and never read from the database per packet.
- main.py (root) calls start(config) once before capture, and runs
  serve_requests() in a small background thread.
- The dashboard runs without root, so it never calls this file. A click writes
  a request into the database (db.add_request); serve_requests() applies it
  within about POLL_SECONDS and writes back the result.

Order of every switch: the firewall first, then current(), then the database.
If the firewall refuses, nothing else changes, so current() and the database
always say what the firewall really does.
"""

import time
import traceback

import db
import firewall
import responder




# Available system modes
MODES = ("watch", "hide", "fight")

# Modes that include SSH hiding
HIDE_MODES = ("hide", "fight")

# Check dashboard requests every second
POLL_SECONDS = 1.0

# Current system mode
_current = "watch"

# Default SSH port
_ssh_port = 22                         # set from config.yaml by start()






def current() -> str:
    # Return the current system mode
    return _current








def start(config: dict, now: float | None = None) -> None:
    global _current, _ssh_port

    # Read configuration
    _ssh_port = int(config["ssh_port"])
    responder.configure(config)

    # Read the last saved system mode
    saved = db.current_mode()

    try:
        # Initialize firewall rules
        firewall.load(config)

        # Restore SSH hiding according to the saved mode
        firewall.set_hide(saved in HIDE_MODES, _ssh_port)

        _current = saved

        # Restore relevant previous blocks
        responder.restore(saved, now)

    except firewall.FirewallError as error:
        db.set_status("firewall", False, str(error), now)
        raise

    # Report successful initialization
    db.set_status("firewall", True,
                  f"rules loaded (mode {saved})", now)

    # Cancel old pending dashboard requests
    db.cancel_requests(
        "not applied: main.py was not running", now
    )









def set_mode(mode: str, now: float | None = None) -> str:
    global _current

    # Validate the requested mode
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}")

    # Prevent new blocks between clearing existing blocks
    # and completing the mode switch.
    with responder.lock:

        # Nothing to change
        if mode == _current:
            return f"already in {mode}"

        try:
            # Clear existing blocks before leaving Fight mode
            if _current == "fight":
                responder.clear_all("left Fight back mode", now)

            # Apply the requested firewall behavior
            firewall.set_hide(mode in HIDE_MODES, _ssh_port)

        except firewall.FirewallError as error:
            # Report failure and keep the current mode unchanged
            db.set_status("firewall", False, str(error), now)
            raise

        # Update the mode only after successful firewall operations
        db.set_status("firewall", True, f"rules loaded (mode {mode})", now)
        _current = mode
        db.add_mode_change(mode, now)

    return f"switched to {mode}"








_forget_all = None          # set by main.py: the detector's forget_all


def use_detector(forget_all) -> None:
    """main.py connects the detector here, so a reset request can reach it.

    Kept as a callback because modes.py is Role B and knows nothing else about
    Role A: without it a reset request fails with a clear reason instead of
    reaching into the detector.
    """
    global _forget_all
    _forget_all = forget_all


def reset_detector() -> str:
    """Clear the detector's working memory: every machine starts again from nothing.

    Only memory. Saved incidents, active blocks, the mode and the firewall rules
    are all untouched, so protection never drops while the reset happens.
    """
    if _forget_all is None:
        raise ValueError("the detector is not running, so there is nothing to reset")
    forgotten = _forget_all()
    if not forgotten:
        return "detector reset: nothing was being tracked"
    return f"detector reset: {forgotten} machine(s) forgotten"


def handle_requests(now: float | None = None) -> None:

    # Read all pending requests
    for request in db.pending_requests():
        try:
            # Handle a mode change
            if request["kind"] == "mode":
                result = set_mode(request["value"], now)

            # Handle a manual unblock
            elif request["kind"] == "unblock":
                result = responder.unblock(request["value"], now)

            # Handle a detector reset
            elif request["kind"] == "reset":
                result = reset_detector()

            else:
                raise ValueError(
                    f"unknown request kind {request['kind']!r}"
                )

        # Report failure
        except (ValueError, firewall.FirewallError) as error:
            db.finish_request(request["id"], False, str(error), now)

        # Report success
        else:
            db.finish_request(request["id"], True, result, now)









def serve_requests() -> None:

    # Keep checking for dashboard requests
    while True:

        # Wait one second
        time.sleep(POLL_SECONDS)

        try:
            # Process pending requests
            handle_requests()

        except Exception:
            # Print the error without stopping the thread
            traceback.print_exc()