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
At the connect step, Role B's db.save_incident and responder.on_incident plug
in at alerts.publish, which live() calls for every incident.
"""
import argparse
import time

import alerts
import capture
from capture import load_config
from replay import read_records
from rules import live_mode, live_recently_knocked, seconds_text


def delay_text(seconds: float | None) -> str:
    """The line live() prints under each incident; None at the end of the run."""
    if seconds is None:
        return "  shown at the end of the run (Ctrl+C), not after a packet"
    return f"  shown {seconds_text(seconds)} s after the packet that triggered it"


def live(config: dict, clock=time.time) -> None:
    """clock is a parameter only so that the tests can give a fixed time.

    A packet's time is the kernel's clock time when the packet arrived (Scapy
    reads the kernel's timestamp), and alerts.now is the time of the packet
    being handled, the one that triggered the publish. So the delay includes
    the time the packet waited in the receive buffer while we decoded earlier
    ones. The clock is read just before alerts.publish, which prints the
    incident at once: work that Role B adds to publish later doesn't count.
    """
    ended = False            # True from Ctrl+C on: what finish() publishes was triggered by no packet

    def publish(incident):
        shown = clock()
        alerts.publish(incident)               # the connection point (CLAUDE.md)
        print(delay_text(None if ended else shown - detector.alerts.now), flush=True)

    detector = alerts.Detector(config, live_mode, live_recently_knocked, publish=publish)
    try:
        capture.run_live(detector.handle, config["interface"], config["protected_ip"],
                         config["knock"]["udp_port"], on_knock=capture.send_knock)
    except PermissionError:
        raise SystemExit("Live capture needs root: sudo .venv/bin/python main.py")
    finally:
        ended = True
        detector.finish()          # run_live returns at Ctrl+C: publish what is still held back


def replay(path: str, mode: str, config: dict) -> None:
    detector = alerts.Detector(config, lambda: mode, lambda ip: False, publish=alerts.show)
    for record in read_records(path, config["protected_ip"], config["knock"]["udp_port"]):
        detector.handle(record)
    detector.finish()


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Port scan detection and defense (see CLAUDE.md).")
    parser.add_argument("--replay", metavar="PCAP", help="run on a recording instead of live (no root needed)")
    parser.add_argument("--mode", choices=["watch", "hide", "fight"],
                        help="with --replay: the mode to replay in (default watch)")
    args = parser.parse_args(argv)
    if args.mode and not args.replay:
        parser.error("--mode works only with --replay: live mode reads the current mode")
    config = load_config()
    if args.replay:
        replay(args.replay, args.mode or "watch", config)
    else:
        live(config)


if __name__ == "__main__":
    main()
