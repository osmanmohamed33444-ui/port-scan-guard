"""Feeds a saved .pcap file through the same code as live capture. Role A.

Usage: python replay.py recordings/t3_syn.pcap   (no root needed)

Replay only observes: it must never change the firewall. So a knock in a
recording goes to ignore_knock, never to the real knock checker (which opens
port 22). The same rule will apply to Fight back: replay never blocks anyone.
"""
import sys

from scapy.all import IP, PcapReader

from capture import load_config, parse


def ignore_knock(packet) -> None:
    """The replay stand-in for knock_checker.handle_knock: only logs."""
    print(f"replay: knock packet from {packet[IP].src} not passed on (replay never opens the firewall)")


def read_records(path: str, protected_ip: str, knock_port: int, on_knock=ignore_knock):
    """Yields the records of a recording one by one, in the order they were captured."""
    with PcapReader(path) as reader:
        for packet in reader:
            record = parse(packet, protected_ip, knock_port, on_knock)
            if record is not None:
                yield record


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python replay.py <file.pcap>")
    config = load_config()
    for record in read_records(sys.argv[1], config["protected_ip"], config["knock"]["udp_port"]):
        print(record)
