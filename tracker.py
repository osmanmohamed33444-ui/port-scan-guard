"""Follows each port: open or closed, and how the contact ended. Role A.

For each sender it keeps the ports it tried, when, with which kinds of probe,
and how each attempt ended: our SYN-ACK means open, our RST means closed.

After our SYN-ACK, how the sender goes on in that connection is its reaction,
which tells SYN and full-connection scans apart (A5):
- RST as its first reply: a half-open probe (SYN scan);
- ACK, then RST or FIN before it sent any data: a full-connection probe;
- ACK, then data: a normal connection, which is no scan evidence.
Records keep no payload length, so PSH is the sign of data; pure ACKs in
between decide nothing. Each connection gets its own reaction, so normal
visits to a port never hide a later scan of the same port.

A sender is the pair (claimed address, source MAC). A spoofed scan claiming
the admin's address therefore never mixes with the admin's own connections.
Who really sent the packets is decided later by unmasking (A6).

update(record) returns an Event for the rules (A4), or None:
- "attempt": a packet that starts a new contact (SYN, NULL, FIN or Xmas).
  probe is the kind of this attempt; first_try is True the first time this
  sender tries this port.
- "answer": our first answer for a port, open or closed. It comes once per
  port, so TRW (R3) counts only the first try at each port.
- "reaction": a connection's reaction, once it is known (once per connection).

Usage: python tracker.py recordings/t3_syn.pcap   (prints one line per sender)
"""
import sys
from dataclasses import dataclass, field

from capture import TcpRecord, load_config
from replay import read_records

TCP_FLAGS = "FSRPAU"   # the flags that matter here; ECN letters (E, C) are ignored


def probe_kind(flags: str) -> str | None:
    """The kind of a packet that starts a new contact, or None for any other packet.

    A packet with only FIN (or FIN+PSH+URG, or no flags) can't be part of a normal
    connection: every packet in a connection after the first carries ACK.
    """
    main = {flag for flag in flags if flag in TCP_FLAGS}
    if "S" in main and "A" not in main:
        return "SYN"
    if not main:
        return "NULL"
    if main == {"F"}:
        return "FIN"
    if main == {"F", "P", "U"}:
        return "XMAS"
    return None


@dataclass
class PortState:
    port: int
    first_seen: float              # time of the first attempt
    last_seen: float               # time of the latest attempt
    probe: str                     # kind of the first attempt: "SYN", "NULL", "FIN" or "XMAS"
    tries: int = 1
    result: str | None = None      # our first answer: "open" or "closed"; None while unanswered
    # the reaction in each connection we SYN-ACKed: "half-open", "full-connection" or "normal"
    reactions: set[str] = field(default_factory=set)


@dataclass
class Sender:
    ip: str                        # the address the packets claim
    mac: str                       # the network card they came from
    first_seen: float
    last_seen: float               # time of the latest attempt
    ports: dict[int, PortState] = field(default_factory=dict)
    probes: dict[str, set[int]] = field(default_factory=dict)   # kind of each attempt -> the ports it went to
    reply_macs: set[str] = field(default_factory=set)   # where our replies went (spoofing shows here)


@dataclass(frozen=True)
class Event:
    kind: str                      # "attempt", "answer" or "reaction"
    time: float
    sender: Sender
    port: PortState
    first_try: bool = False        # attempts only: True the first time this sender tries this port
    probe: str | None = None       # attempts only: the kind of THIS attempt (PortState.probe is the first)


class Tracker:
    def __init__(self):
        self.senders: dict[tuple[str, str], Sender] = {}     # (ip, mac) -> Sender
        # A connection is (sender ip, sender port, our port); it points to the attempt that opened it.
        self._connections: dict[tuple[str, int, int], tuple[Sender, PortState]] = {}
        # Connections we answered with SYN-ACK whose reaction is not known yet: "SYN-ACK"
        # while we wait for the sender's first reply, "ACK" once it completed the handshake.
        self._following: dict[tuple[str, int, int], str] = {}

    def update(self, record) -> Event | None:
        if not isinstance(record, TcpRecord):
            return None          # ARP records are for unmasking (A6)
        if record.direction == "in":
            return self._incoming(record)
        return self._outgoing(record)

    def forget(self, mac: str) -> None:
        """Drop every sender behind this card, and the connections they opened.

        Called by Detector when the card has been silent for alerts.forget_seconds,
        so its next probe is a first try again and our first answer counts again.
        """
        for sender_key in [k for k in self.senders if k[1] == mac]:
            del self.senders[sender_key]
        gone = [c for c, (sender, _) in self._connections.items() if sender.mac == mac]
        for connection in gone:
            del self._connections[connection]
            self._following.pop(connection, None)

    def _incoming(self, r: TcpRecord) -> Event | None:
        connection = (r.src_ip, r.sport, r.dport)
        kind = probe_kind(r.flags)
        if kind is not None:
            return self._attempt(r, connection, kind)

        # Any other packet belongs to a connection. We follow only the ones we
        # answered with SYN-ACK, and only packets from the card that sent the attempt.
        stage = self._following.get(connection)
        if stage is None:
            return None          # e.g. the operator's SSH session, open before we started
        sender, port = self._connections[connection]
        if sender.mac != r.src_mac:
            return None          # another card, e.g. the real owner of a spoofed address
        if stage == "SYN-ACK":
            if "R" in r.flags:
                return self._reaction(r, connection, "half-open")
            if "A" not in r.flags:
                return None
            self._following[connection] = "ACK"     # handshake complete; this packet may carry more
        if "P" in r.flags:
            return self._reaction(r, connection, "normal")
        if "R" in r.flags or "F" in r.flags:
            return self._reaction(r, connection, "full-connection")
        return None              # a pure ACK decides nothing

    def _reaction(self, r: TcpRecord, connection, reaction: str) -> Event:
        sender, port = self._connections[connection]
        del self._following[connection]             # known: later packets of this connection don't matter
        port.reactions.add(reaction)
        return Event("reaction", r.time, sender, port)

    def _attempt(self, r: TcpRecord, connection, kind: str) -> Event:
        sender = self.senders.get((r.src_ip, r.src_mac))
        if sender is None:
            sender = Sender(r.src_ip, r.src_mac, r.time, r.time)
            self.senders[(r.src_ip, r.src_mac)] = sender
        sender.last_seen = r.time
        port = sender.ports.get(r.dport)
        first_try = port is None
        if first_try:
            port = PortState(r.dport, r.time, r.time, kind)
            sender.ports[r.dport] = port
        else:
            port.tries += 1
            port.last_seen = r.time
        sender.probes.setdefault(kind, set()).add(r.dport)
        self._connections[connection] = (sender, port)
        return Event("attempt", r.time, sender, port, first_try, kind)

    def _outgoing(self, r: TcpRecord) -> Event | None:
        # Our replies are matched by address and ports only: in a spoofed scan
        # they go to the real owner of the address, a different MAC.
        connection = (r.dst_ip, r.dport, r.sport)
        found = self._connections.get(connection)
        if found is None:
            return None          # not an answer to any attempt we saw
        sender, port = found
        sender.reply_macs.add(r.dst_mac)
        if "S" in r.flags and "A" in r.flags:
            answer = "open"
            self._following.setdefault(connection, "SYN-ACK")   # a resent SYN-ACK keeps the stage reached
        elif "R" in r.flags:
            answer = "closed"
        else:
            return None          # data inside a connection
        if port.result is not None:
            return None          # a retransmission, or an answer to a repeat
        port.result = answer
        return Event("answer", r.time, sender, port)


def summary(tracker: Tracker) -> list[str]:
    """One line per sender, in the order they first appeared."""
    lines = []
    for s in tracker.senders.values():
        results = [p.result for p in s.ports.values()]
        kinds = ", ".join(f"{len(ports)} {kind}" for kind, ports in s.probes.items())
        open_ports = ", ".join(f"{p.port} ({', '.join(sorted(p.reactions)) or 'no reaction'})"
                               for p in s.ports.values() if p.result == "open")
        lines.append(
            f"{s.ip} mac {s.mac}: {len(s.ports)} ports ({kinds}), {results.count('closed')} closed, "
            f"{results.count(None)} unanswered, open: {open_ports or 'none'}; "
            f"replies went to {', '.join(sorted(s.reply_macs)) or 'nobody'}")
    return lines


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python tracker.py <file.pcap>")
    config = load_config()
    tracker = Tracker()
    for record in read_records(sys.argv[1], config["protected_ip"], config["knock"]["udp_port"]):
        tracker.update(record)
    for line in summary(tracker):
        print(line)
