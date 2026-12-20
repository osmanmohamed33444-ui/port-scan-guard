"""Starts the program and connects the parts (see CLAUDE.md, connection points).

Both ways run Role A's chain (alerts.Detector) on every record:
- Live, needs root (the human runs it):  sudo .venv/bin/python main.py
  The mode comes from modes.current() and knocks from knock_checker (with
  stand-ins in rules.py until Role B writes them); every incident goes to
  alerts.publish, which prints it until Role B's parts exist. Under each one,
  live() prints how late it was shown: the clock time minus the time of the
  packet that triggered it (A8 measures how late alerts appear on screen).
- On a recording, no root:  python main.py --replay recordings/t7_decoy.pcap [--mode hide]
  A fixed mode and no knocks; incidents are only printed (alerts.show), so a
  replay never reaches the firewall.
Role B (B4) plugs in only in live(): start_defense() loads the firewall rules
and the saved mode before capture, and defend() saves every published incident
(db.save_incident) and then hands it to Fight back (responder.on_incident).
A replay never calls either, so it never reaches the database or the firewall.
"""
import argparse
import threading
import time

import alerts
import capture
import db
import firewall
import modes
import responder
from capture import load_config
from replay import read_records
from rules import live_mode, live_recently_knocked, seconds_text

# B4: Background request processing.
import threading

# B4: Defense and database components.
import db
import firewall
import modes
import responder

# B4: Handle database errors.
import sqlite3


def delay_text(seconds: float | None) -> str:
    """The line live() prints under each incident; None at the end of the run."""

    # Handle incidents published at the end of the run.
    if seconds is None:
        return "  shown at the end of the run (Ctrl+C), not after a packet"

    # Display the detection and publication delay.
    return f"  shown {seconds_text(seconds)} s after the packet that triggered it"




def report_detector(ok: bool, message: str) -> None:
    """Report the detector's health to the database."""

    try:
        # Update the detector's status displayed on the dashboard.
        db.set_status("detector", ok, message)

    except sqlite3.Error as error:
        # A database error must not interrupt packet capture.
        print(f"database error, detector status not saved: {error}",
              flush=True)






# B4: Initialize the defense components.
def start_defense(config: dict) -> None:
    """Initialize the defense system before starting packet capture."""

    try:
        # Load firewall rules and restore the saved mode and blocks.
        modes.start(config)

    except firewall.FirewallError as error:
        # B4: Report that the detector could not start.
        report_detector(False, f"not started: {error}")
        raise SystemExit(f"Cannot load the firewall rules: {error}")

    # Start the background thread that handles dashboard requests.
    threading.Thread(target=modes.serve_requests, daemon=True).start()






# B4: Connect detected incidents to the defense components.
def defend(incident) -> None:
    try:
        # Save or update the incident in the database.
        db.save_incident(incident)

    except sqlite3.Error as error:
        # Prevent database errors from stopping the detector.
        print(
            f"database error, incident {incident.id[:8]} "
            f"not saved and not acted on: {error}",
            flush=True
        )

        # Skip the response if the incident was not saved.
        return

    # Evaluate the incident according to the defense policy.
    responder.on_incident(incident)





def live(config: dict, clock=time.time) -> None:

    ended = False

    def publish(incident):
        shown = clock()

        # Publish the incident and display its detection delay.
        alerts.publish(incident)
        print(delay_text(None if ended else shown - detector.alerts.now),
              flush=True)

        # Save the incident and apply the defense response.
        defend(incident)

    # B4: Report health directly from the capture loop.
    def report(line):
        # Preserve the original capture output.
        print(line, flush=True)

        # Update the detector's health on the dashboard.
        report_detector(True, f"capturing on {config['interface']}: {line}")

    start_defense(config)

    # B4: Default status message for normal shutdown.
    stopped = "detector stopped (main.py ended)"

    # B4: Handle failures during detector initialization.
    detector = None

    try:
        detector = alerts.Detector(
            config,
            live_mode,
            live_recently_knocked,
            publish=publish
        )

        # B4: Use capture reports as detector heartbeats.
        capture.run_live(
            detector.handle,
            config["interface"],
            config["protected_ip"],
            config["knock"]["udp_port"],
            on_knock=capture.send_knock,
            report=report
        )

    except PermissionError:
        # B4: Report insufficient permissions.
        stopped = "Live capture needs root: sudo .venv/bin/python main.py"
        raise SystemExit(stopped)

    except Exception as error:
        # B4: Record unexpected detector errors.
        stopped = f"detector stopped by an error: {error!r}"
        raise

    finally:
        ended = True

        # B4: Report that capture has ended before finalizing incidents.
        report_detector(False, stopped)

        # B4: Finalize only if the detector was successfully created.
        if detector is not None:
            try:
                detector.finish()

            except Exception as error:
                # B4: Report errors during incident finalization.
                report_detector(
                    False,
                    f"detector stopped by an error at the end of the run: {error!r}"
                )
                raise





def replay(path: str, mode: str, config: dict) -> None:

    # Create a detector with a fixed mode and no knock permissions.
    detector = alerts.Detector(
        config,
        lambda: mode,
        lambda ip: False,
        publish=alerts.show
    )

    # Read and process records from the recorded PCAP file.
    for record in read_records(
        path,
        config["protected_ip"],
        config["knock"]["udp_port"]
    ):
        detector.handle(record)

    # Publish any remaining incidents.
    detector.finish()






def main(argv=None) -> None:

    # Define the command-line arguments.
    parser = argparse.ArgumentParser(
        description="Port scan detection and defense (see CLAUDE.md)."
    )

    # Allow running the detector on a recorded PCAP file.
    parser.add_argument(
        "--replay",
        metavar="PCAP",
        help="run on a recording instead of live (no root needed)"
    )

    # Allow selecting a fixed protection mode for replay.
    parser.add_argument(
        "--mode",
        choices=["watch", "hide", "fight"],
        help="with --replay: the mode to replay in (default watch)"
    )

    # Parse the command-line arguments.
    args = parser.parse_args(argv)

    # A manually selected mode is allowed only during replay.
    if args.mode and not args.replay:
        parser.error(
            "--mode works only with --replay: live mode reads the current mode"
        )

    # Load the system configuration.
    config = load_config()

    # Run either recorded traffic or live network capture.
    if args.replay:
        replay(args.replay, args.mode or "watch", config)
    else:
        live(config)


# Start the program when this file is executed directly.
if __name__ == "__main__":
    main()