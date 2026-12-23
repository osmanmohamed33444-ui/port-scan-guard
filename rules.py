"""Detection rules R1, R2, R3 (TRW) and the Hide-mode signal. Role A.

Rules.check(event) takes each tracker event and returns a list of Detections
(usually empty). A Detection marks the moment a rule fires, with what A8
measures: how many attempts the sender had made and how many seconds after
its first attempt. The evidence keeps growing after that moment (a fast scan
goes on to 1000 ports), so Rules.evidence(sender) gives the current text of
every rule that fired, for A7's explanation.

- R1, fast scan: min_ports or more different ports among all attempts inside
  the last window_seconds. Fires once per burst; it fires again only after the
  sender was quiet for a whole window.
- R2, stealth probes: a NULL, FIN or Xmas probe (each attempt's own kind).
  Fires once per sender and kind; later probes only raise the counts.
- R3, TRW (Jung, Paxson, Berger and Balakrishnan, 2004): each sender's score
  starts at 1; our first answer for each port multiplies it by factor (closed)
  or divides it (open). At scanner_threshold it fires; at normal_threshold the
  sender is normal. Either decision is final for that sender.
- HIDE: in Hide mode (and Fight back, which includes it), an attempt at the
  SSH port without a recent knock. Fires once per sender; later tries only
  raise the count.

Scan type (A5): scan_type(senders) gives an incident's label, "SYN",
"CONNECT", "NULL", "FIN", "XMAS" or "UNKNOWN", with a text saying why. It is
not a rule (it never raises an alert) and it keeps nothing: it reads the
tracker's current state, so it is worked out again whenever it is needed. A
label can change while a scan goes on: in T4 and T9 it is still UNKNOWN when
R1 and R3 fire, because port 22 comes later.

Each rule keeps its state per tracker sender, the pair (claimed address, MAC).

Nothing resets during a run: the tracker keeps each port's first answer, and
an R3 decision is final. A slow scan after a fast scan from the same machine
in one run gives R3 nothing, and attempts and seconds would count from the
earlier test. So each live test (A8) and each part of the demo starts with a
fresh program run, like each recording. Forgetting idle senders would need a
new config.yaml key, still to be decided by both of us.

Usage: python rules.py recordings/t6_slow.pcap [--mode watch|hide|fight]
"""
import argparse
from collections import deque
from dataclasses import dataclass, field

import knock_checker
import modes
from capture import load_config
from replay import read_records
from tracker import Event, Sender, Tracker

HIDE_MODES = ("hide", "fight")      # Fight back includes everything Hide does
STEALTH = {"NULL": "no flags", "FIN": "only FIN", "XMAS": "FIN+PSH+URG"}
EXAMPLES = 10                       # example ports in a Detection


def live_mode() -> str:
    """Live stand-in: modes.current() once Role B writes it, "watch" until then."""
    current = getattr(modes, "current", None)
    return "watch" if current is None else current()


def live_recently_knocked(ip: str) -> bool:
    """Live stand-in: knock_checker.recently_knocked(ip) once it exists, False until then."""
    check = getattr(knock_checker, "recently_knocked", None)
    return False if check is None else check(ip)


def seconds_text(seconds: float) -> str:
    """Seconds for the evidence text: 3 significant digits below 100 (0.014, 1.4,
    13.9), whole seconds from 100 on (105, 26000). Plain :.3g would switch to
    scientific notation from 999.5 on ("1e+03", "2.6e+04")."""
    if seconds < 100:
        return f"{seconds:.3g}"
    return f"{seconds:.0f}"


@dataclass(frozen=True)
class Detection:
    rule: str          # "R1", "R2", "R3" or "HIDE"
    time: float        # packet time of the event that made it fire
    sender: Sender     # the tracker's (address, MAC) sender
    attempts: int      # this sender's attempts so far, repeats included (A8: probes until detection)
    seconds: float     # time since this sender's first attempt (A8: detection speed)
    ports: tuple       # up to EXAMPLES example ports
    text: str          # the evidence at that moment


def key(sender: Sender) -> tuple[str, str]:
    return (sender.ip, sender.mac)


def forget_card(senders: dict, mac: str) -> None:
    """Drop every sender of this card from one rule's state. A sender key is
    (claimed address, MAC), so one card can have many: all of T7's 11 addresses."""
    for sender_key in [k for k in senders if k[1] == mac]:
        del senders[sender_key]


# --- R1: fast scan ---

@dataclass
class R1State:
    window: deque = field(default_factory=deque)     # (time, port) of attempts in the window, oldest first
    counts: dict = field(default_factory=dict)       # port -> attempts in the window
    last_time: float | None = None                   # time of the sender's latest attempt
    armed: bool = True                               # False during a burst that already fired
    burst_ports: dict = field(default_factory=dict)  # ports of the current burst, in order (values unused)
    burst_start: float = 0.0
    burst_end: float = 0.0

    def text(self) -> str:
        return (f"R1: {len(self.burst_ports)} different ports in "
                f"{seconds_text(self.burst_end - self.burst_start)} seconds")


class R1:
    name = "R1"

    def __init__(self, config: dict):
        self.min_ports = config["r1"]["min_ports"]
        self.window_seconds = config["r1"]["window_seconds"]
        self.senders: dict[tuple, R1State] = {}

    def check(self, event: Event):
        if event.kind != "attempt":
            return None
        s = self.senders.setdefault(key(event.sender), R1State())
        time, port = event.time, event.port.port

        # Quiet for a whole window: the burst is over, R1 may fire again.
        # (Re-arming as soon as the count dropped below min_ports would make a
        # scan running at about that rate fire again and again.)
        if s.last_time is not None and time - s.last_time >= self.window_seconds:
            s.armed = True
        s.last_time = time

        s.window.append((time, port))
        s.counts[port] = s.counts.get(port, 0) + 1
        while s.window[0][0] <= time - self.window_seconds:
            _, old_port = s.window.popleft()
            s.counts[old_port] -= 1
            if s.counts[old_port] == 0:
                del s.counts[old_port]

        if not s.armed:                       # the burst goes on: only the evidence grows
            s.burst_ports[port] = None
            s.burst_end = time
            return None
        if len(s.counts) < self.min_ports:
            return None
        s.armed = False
        s.burst_start, s.burst_end = s.window[0][0], time
        s.burst_ports = dict.fromkeys(s.counts)
        return s.text(), list(s.counts)[:EXAMPLES]

    def evidence(self, sender: Sender) -> list[str]:
        s = self.senders.get(key(sender))
        return [s.text()] if s is not None and s.burst_ports else []


# --- R2: stealth probes ---

class R2:
    name = "R2"

    def __init__(self, config: dict):
        self.senders: dict[tuple, dict[str, list]] = {}   # sender -> kind -> [probes, ports in order]

    def check(self, event: Event):
        if event.kind != "attempt" or event.probe not in STEALTH:
            return None
        kinds = self.senders.setdefault(key(event.sender), {})
        first = event.probe not in kinds
        seen = kinds.setdefault(event.probe, [0, {}])
        seen[0] += 1
        seen[1][event.port.port] = None
        if not first:
            return None
        return self.text(event.probe, seen), [event.port.port]

    @staticmethod
    def text(kind: str, seen: list) -> str:
        probes, ports = seen
        return (f"R2: {probes} {kind} probe{'s' if probes != 1 else ''} ({STEALTH[kind]}) "
                f"to {len(ports)} port{'s' if len(ports) != 1 else ''}")

    def evidence(self, sender: Sender) -> list[str]:
        return [self.text(kind, seen) for kind, seen in self.senders.get(key(sender), {}).items()]


# --- R3: TRW ---

@dataclass
class R3State:
    score: float = 1.0
    closed: int = 0
    open: int = 0
    closed_ports: list = field(default_factory=list)   # first EXAMPLES closed ports
    decision: str | None = None                        # "scanner" or "normal": final


class R3:
    name = "R3"

    def __init__(self, config: dict):
        self.factor = config["trw"]["factor"]
        self.scanner_threshold = config["trw"]["scanner_threshold"]
        self.normal_threshold = config["trw"]["normal_threshold"]
        self.senders: dict[tuple, R3State] = {}

    def check(self, event: Event):
        if event.kind != "answer":            # answers come once per port: first tries only
            return None
        s = self.senders.setdefault(key(event.sender), R3State())
        if s.decision is not None:
            return None                       # the test has ended for this sender
        if event.port.result == "closed":
            s.score *= self.factor
            s.closed += 1
            if len(s.closed_ports) < EXAMPLES:
                s.closed_ports.append(event.port.port)
        else:
            s.score /= self.factor
            s.open += 1
        if s.score >= self.scanner_threshold:
            s.decision = "scanner"
            return self.text(s), s.closed_ports
        if s.score <= self.normal_threshold:
            s.decision = "normal"             # no detection: we stop watching this sender
        return None

    def text(self, s: R3State) -> str:
        return (f"R3: {s.closed} closed and {s.open} open ports, score {s.score:g} "
                f"(scanner at {self.scanner_threshold:g})")

    def evidence(self, sender: Sender) -> list[str]:
        s = self.senders.get(key(sender))
        return [self.text(s)] if s is not None and s.decision == "scanner" else []


# --- HIDE: SSH port without a knock ---

class Hide:
    name = "HIDE"

    def __init__(self, config: dict, current_mode, recently_knocked):
        self.ssh_port = config["ssh_port"]
        self.current_mode = current_mode
        self.recently_knocked = recently_knocked
        self.senders: dict[tuple, int] = {}   # sender -> port-22 tries without a knock

    def check(self, event: Event):
        if (event.kind != "attempt" or event.port.port != self.ssh_port
                or self.current_mode() not in HIDE_MODES
                or self.recently_knocked(event.sender.ip)):
            return None
        tries = self.senders.get(key(event.sender), 0) + 1
        self.senders[key(event.sender)] = tries
        if tries > 1:
            return None
        return self.text(tries), [self.ssh_port]

    def text(self, tries: int) -> str:
        return f"HIDE: port {self.ssh_port} tried {tries} time{'s' if tries != 1 else ''} without a knock"

    def evidence(self, sender: Sender) -> list[str]:
        tries = self.senders.get(key(sender))
        return [self.text(tries)] if tries else []


# --- all rules together ---

class Rules:
    def __init__(self, config: dict, current_mode, recently_knocked):
        """current_mode and recently_knocked have no defaults on purpose: live
        passes live_mode and live_recently_knocked; replay passes a fixed mode,
        so the same recording always gives the same detections."""
        self.r1 = R1(config)
        self.r2 = R2(config)
        self.r3 = R3(config)
        self.hide = Hide(config, current_mode, recently_knocked)
        self.attempts: dict[tuple, int] = {}

    def check(self, event: Event) -> list[Detection]:
        sender = event.sender
        if event.kind == "attempt":
            self.attempts[key(sender)] = self.attempts.get(key(sender), 0) + 1
        found = []
        for rule in (self.r1, self.r2, self.r3, self.hide):
            hit = rule.check(event)
            if hit is not None:
                text, ports = hit
                found.append(Detection(rule.name, event.time, sender,
                                       self.attempts.get(key(sender), 0),
                                       event.time - sender.first_seen, tuple(ports), text))
        return found

    def evidence(self, sender: Sender) -> list[str]:
        """The current evidence of every rule that fired for this sender."""
        return [line for rule in (self.r1, self.r2, self.r3, self.hide)
                for line in rule.evidence(sender)]

    def forget(self, mac: str) -> None:
        """Forget every sender behind this card, in every rule.

        Called by Detector when the card has been silent for alerts.forget_seconds.
        R3's decision is final per sender, and R2 fires once per sender and kind,
        so without this a returning scanner would give the rules nothing new.
        """
        for senders in (self.r1.senders, self.r2.senders, self.r3.senders,
                        self.hide.senders, self.attempts):
            forget_card(senders, mac)


# --- scan type (A5) ---

KINDS = ("NULL", "FIN", "XMAS", "SYN")   # on a tie in ports the earlier kind wins: stealth before SYN


def ports_text(ports) -> str:
    """"port 22" or "ports 22, 8080": up to EXAMPLES ports, in order."""
    ports = sorted(ports)
    return ("port " if len(ports) == 1 else "ports ") + ", ".join(map(str, ports[:EXAMPLES]))


def probes_text(kind: str, count: int) -> str:
    what = "SYN probes" if kind == "SYN" else f"probes with {STEALTH[kind]}"
    return f"{what} to {count} port{'s' if count != 1 else ''}"


def scan_type(senders: list[Sender]) -> tuple[str, str]:
    """(label, text) for the tracker senders of one incident: one sender today;
    A6 will pass every sender behind one network card. Decoys get no answers,
    so they never change the label.

    1. The kind of probe that went to the most ports, counting each attempt's
       own kind (Sender.probes). On a tie a stealth kind wins: its flags prove
       a scan, while a SYN can be a normal visit. One odd probe (nmap -O adds
       a NULL and an Xmas probe) doesn't relabel a 1000-port SYN scan.
    2. NULL, FIN or XMAS: the flags alone decide, on open and closed ports.
    3. SYN: syn_type() decides from the reactions on open ports.
    """
    tried = {kind: set().union(*(s.probes.get(kind, ()) for s in senders)) for kind in KINDS}
    kind = max(KINDS, key=lambda k: len(tried[k]))      # max keeps the first of equal kinds
    others = [probes_text(k, len(tried[k])) for k in KINDS if k != kind and tried[k]]
    also = f"; also {', '.join(others)}" if others else ""
    if kind != "SYN":
        return kind, f"{kind}: {probes_text(kind, len(tried[kind]))}{also}"
    label, why = syn_type(senders)
    return label, f"{label}: {why}{also}"


def syn_type(senders: list[Sender]) -> tuple[str, str]:
    """SYN, CONNECT or UNKNOWN, from how the senders went on after our SYN-ACKs.

    A half-open probe makes it SYN, otherwise a full-connection probe makes it
    CONNECT. Half-open wins because normal software also opens a connection and
    closes it unused now and then, but hardly ever answers our SYN-ACK with
    RST. Normal connections (with data) are no scan evidence. Otherwise it is
    UNKNOWN, and the text gives the reason that stops the decision now, in this
    order: an open port still waiting for the sender's reaction (or our SYN-ACK
    went to another card), only normal connections, only closed ports, no
    answer from us at all.
    """
    reacted = {"half-open": set(), "full-connection": set(), "normal": set()}   # -> open ports
    waiting, other_macs, closed = set(), set(), False
    for s in senders:
        for p in s.ports.values():
            if p.result == "closed":
                closed = True
            elif p.result == "open":
                for reaction in p.reactions:
                    reacted[reaction].add(p.port)
                if not p.reactions:
                    waiting.add(p.port)
                    other_macs |= s.reply_macs - {s.mac}
    if reacted["half-open"]:
        why = (f"on open {ports_text(reacted['half-open'])} the sender answered our SYN-ACK "
               f"with RST (half-open scan)")
        if reacted["full-connection"]:
            why += (f"; on {ports_text(reacted['full-connection'])} it also completed a "
                    f"connection and closed it without sending data")
        return "SYN", why
    if reacted["full-connection"]:
        return "CONNECT", (f"on open {ports_text(reacted['full-connection'])} the sender completed "
                           f"the connection with ACK, then closed it without sending data "
                           f"(full-connection scan)")
    if waiting and other_macs:
        return "UNKNOWN", (f"our SYN-ACK on open {ports_text(waiting)} went to a different network "
                           f"card ({', '.join(sorted(other_macs))}) from the one that sent the "
                           f"probes, so the scanner's reaction was never seen")
    if waiting:
        return "UNKNOWN", (f"after our SYN-ACK on open {ports_text(waiting)} the sender has not yet "
                           f"sent a RST, a close or data, so a SYN scan and a full-connection scan "
                           f"can't be told apart")
    if reacted["normal"]:
        why = (f"the sender only made normal connections on open {ports_text(reacted['normal'])} "
               f"(it sent data), which are no scan evidence")
        if closed:
            why += ("; every other port we answered was closed, where a SYN scan and a "
                    "full-connection scan look the same")
        return "UNKNOWN", why
    if closed:
        return "UNKNOWN", ("only closed ports were hit; there our RST ends the attempt before the "
                           "sender can react, so a SYN scan and a full-connection scan look the same")
    return "UNKNOWN", "we answered none of these probes, so the sender's reaction could not be seen"


def detect(path: str, config: dict, mode: str = "watch"):
    """Replays a recording through the tracker and the rules, with a fixed mode
    and no knocks (the recordings contain none). Returns (tracker, rules, detections)."""
    tracker = Tracker()
    rules = Rules(config, current_mode=lambda: mode, recently_knocked=lambda ip: False)
    detections = []
    for record in read_records(path, config["protected_ip"], config["knock"]["udp_port"]):
        event = tracker.update(record)
        if event is not None:
            detections.extend(rules.check(event))
    return tracker, rules, detections


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Replay a recording through the rules.")
    parser.add_argument("pcap")
    parser.add_argument("--mode", choices=["watch", "hide", "fight"], default="watch")
    args = parser.parse_args()
    config = load_config()
    tracker, rules, detections = detect(args.pcap, config, args.mode)
    for d in detections:
        print(f"{d.rule} fired: {d.sender.ip} mac {d.sender.mac}, attempt {d.attempts}, "
              f"{d.seconds:.3f} s after its first attempt: {d.text}")
    fired = {key(d.sender): d.sender for d in detections}
    if fired:
        print("evidence at the end:")
    for sender in fired.values():
        print(f"  {sender.ip} mac {sender.mac}: " + "; ".join(rules.evidence(sender)))
        print(f"    scan type {scan_type([sender])[1]}")
