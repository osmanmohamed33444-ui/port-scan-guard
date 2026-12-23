"""One incident per attacker, kept up to date and published. Role A.

Detector runs Role A's whole chain on one record, the same live and on a
recording: the tracker (A3), the address-to-card facts (A6), the rules (A4),
then Alerts.

Alerts keeps one incident per card (MAC), A6's grouping:
- It starts when the first rule (R1, R2, R3 or HIDE) fires for any sender
  behind the card. Every later detection from any sender behind it goes into
  the same incident: T7's 11 addresses are one incident, and so are T9's four
  runs.
- It ends only when the card goes quiet for alerts.forget_seconds. While the
  card keeps probing, a later scan updates the same incident rather than
  starting a new one, because the tracker and the rules keep their evidence
  (an R3 decision is final, R2 fires once per kind) and a second incident
  would start without it. Detector._forget_if_idle drops the whole card after
  the gap, so an attacker who comes back later gets a new incident, with its
  own id and start time, which Fight back may block again. Set
  forget_seconds to 0 for the behaviour before 2026-12-21, when nothing was
  ever forgotten and only restarting the program cleared a card.

Severity and confirmed:
- Strong evidence: R3 (TRW decided "scanner"), or R1 together with R2 or
  HIDE. R2 and HIDE can each fire on one packet (one Xmas packet to port 22 in
  Hide mode fires both), and R1 alone means most of its ports were open or
  unanswered, so none of those is enough alone. R3 alone must be: nmap -T1
  tries ports in random order, so a slow scan may reach port 22 hours later.
- confirmed: strong evidence and a named attacker, never "unknown". Fight back
  acts only on confirmed incidents. It is worked out again every time, so it
  goes back to False if a later fact contests the attacker.
- severity: "high" with strong evidence, "medium" for R1 or R2 without it,
  "low" for HIDE alone (most likely an administrator who forgot to knock).

Publishing, by packet time only, so a replay always gives the same incidents:
- At once when the incident starts, and when a field in AT_ONCE changes: the
  rules, the scan type, the unmasking result (attacker_ip, decoy_ips,
  spoofed), the severity or confirmed.
- Any other change (last_seen, ports_tried, sample_ports, the counts in the
  explanation) is held back, and published once the incident has gone
  alerts.update_seconds without a publish (checked at every record), and at
  the end of the run. A burst gives at most one update per update_seconds.
- Each publish sends a new Incident with the same id: uuid5 of the card and
  the start time, so a replay gives the same ids.

Building an incident costs 10 ms on T7's card (scan_type reads 11 senders of
1000 ports each), so _changes() has one built only when the record can have
changed a field in AT_ONCE: a rule fired for the card, a reaction after our
SYN-ACK, an attempt from a new address of the card or of another kind than
its label, or a new fact. An answer, or an attempt at one more port, only
grows counts. The tests check that this publishes exactly what building
every incident after every record would.
"""
import copy
import uuid
from dataclasses import dataclass, field
from datetime import datetime

from capture import TcpRecord
from models import Incident
from rules import EXAMPLES, STEALTH, Rules, key, scan_type
from tracker import Event, Tracker
from unmask import Facts, card_senders, unmask

ORDER = ("R1", "R2", "R3", "HIDE")       # the order of the rules in an incident and its explanation
UNKNOWN = "unknown"                       # attacker_ip when no address can be named safely (A6)
AT_ONCE = ("rules", "scan_type", "attacker_ip", "decoy_ips", "spoofed", "severity", "confirmed")


def strong(rules) -> bool:
    """The evidence Fight back may act on: R3, or R1 together with R2 or HIDE."""
    return "R3" in rules or ("R1" in rules and ("R2" in rules or "HIDE" in rules))


def severity(rules) -> str:
    if strong(rules):
        return "high"
    if "R1" in rules or "R2" in rules:
        return "medium"
    return "low"                          # HIDE alone


def at_once(incident: Incident) -> tuple:
    return tuple(getattr(incident, name) for name in AT_ONCE)


def incident_id(mac: str, start: float) -> str:
    """uuid5 of the card and the packet time the incident started: a replay gives the same id."""
    return uuid.uuid5(uuid.NAMESPACE_URL, f"port-scan-guard:incident/{mac}/{start:.6f}").hex


@dataclass
class Card:
    """What Alerts keeps for the incident of one card."""
    mac: str
    id: str
    fired: dict = field(default_factory=dict)    # rule -> {sender key: sender}: the senders it fired for
    claimed: set = field(default_factory=set)    # the card's addresses at the last build
    kind: str = ""                               # the kind of probe behind the label at the last build
    published: Incident | None = None            # the incident as last published
    published_at: float = 0.0                    # the packet time of that publish
    held_back: bool = False                      # a change waits for update_seconds


class Alerts:
    def __init__(self, config: dict, tracker: Tracker, rules: Rules, facts: Facts, publish):
        """publish has no default on purpose: live passes alerts.publish, which reaches
        Role B's parts after the connect step; a replay passes show, which only prints."""
        self.update_seconds = config["alerts"]["update_seconds"]
        self.target_ip = config["protected_ip"]
        self.tracker, self.rules, self.facts, self.publish = tracker, rules, facts, publish
        self.by_name = {rule.name: rule for rule in (rules.r1, rules.r2, rules.r3, rules.hide)}
        self.cards: dict[str, Card] = {}          # mac -> the card's incident
        self.now = 0.0                            # the packet time of the latest record

    def update(self, time: float, event: Event | None, detections: list, new_fact: bool) -> None:
        """Called once for every record, after the tracker, the facts and the rules."""
        self.now = time
        for card in self._changes(event, detections, new_fact):
            incident = self._build(card)
            if card.published is None or at_once(incident) != at_once(card.published):
                self._send(card, incident)
            elif incident != card.published:
                card.held_back = True
        for card in self.cards.values():
            if card.held_back and time - card.published_at >= self.update_seconds:
                self._flush(card)

    def finish(self) -> None:
        """The end of the run (the end of the recording, or Ctrl+C live)."""
        for card in self.cards.values():
            if card.held_back:
                self._flush(card)

    def forget(self, mac: str) -> None:
        """End this card's incident: publish what is still held back, then drop it.

        Called by Detector before the tracker forgets the card, so the final
        publish is still built from the card's full evidence. The card's next
        probe starts a new incident, with a new id and its own start time.
        """
        card = self.cards.pop(mac, None)
        if card is not None and card.held_back:
            self._flush(card)

    def _changes(self, event: Event | None, detections: list, new_fact: bool) -> list[Card]:
        """The cards whose incident this record can have changed in a field in AT_ONCE.
        A card's first detection starts its incident. Any other change of a card's
        senders only grows counts: it is held back, without building the incident."""
        check = {}
        for d in detections:
            card = self.cards.get(d.sender.mac)
            if card is None:
                card = self.cards[d.sender.mac] = Card(d.sender.mac, incident_id(d.sender.mac, self.now))
            card.fired.setdefault(d.rule, {})[key(d.sender)] = d.sender
            check[card.mac] = card
        card = self.cards.get(event.sender.mac) if event is not None else None
        if card is not None and card.mac not in check:
            if event.kind == "reaction" or (event.kind == "attempt" and (
                    event.sender.ip not in card.claimed or event.probe != card.kind)):
                check[card.mac] = card             # the scan type or the unmasking may change
            else:
                card.held_back = True              # an answer, or an attempt at one more port
        if new_fact:
            check.update(self.cards)               # the unmasking may change
        return list(check.values())

    def _build(self, card: Card) -> Incident:
        """The card's incident as it is now, worked out again from the tracker, rules and facts."""
        senders = card_senders(self.tracker, card.mac)
        found = unmask(card.mac, senders, self.facts)
        label, label_text = scan_type(senders)
        card.claimed = {s.ip for s in senders}
        card.kind = label if label in STEALTH else "SYN"
        rules = [rule for rule in ORDER if rule in card.fired]
        first_tried = {}                           # port -> the card's first attempt there
        for s in senders:
            for p in s.ports.values():
                first_tried[p.port] = min(p.first_seen, first_tried.get(p.port, p.first_seen))
        evidence = [line for rule in rules for line in self._evidence(card, rule, found.attacker_ip)]
        return Incident(
            id=card.id, attacker_ip=found.attacker_ip or UNKNOWN, attacker_mac=card.mac,
            target_ip=self.target_ip,
            first_seen=min(s.first_seen for s in senders), last_seen=max(s.last_seen for s in senders),
            rules=rules, scan_type=label, ports_tried=len(first_tried),
            sample_ports=sorted(first_tried, key=lambda port: (first_tried[port], port))[:EXAMPLES],
            severity=severity(rules), confirmed=strong(rules) and found.attacker_ip is not None,
            explanation=f"possible scan: {'; '.join(evidence)}; scan type {label_text}; {found.text}",
            decoy_ips=list(found.decoy_ips), spoofed=found.spoofed)

    def _evidence(self, card: Card, rule: str, attacker_ip: str | None) -> list[str]:
        """The rule's evidence for one sender it fired for: the attacker's own address if it
        is one of them, else the first. When it fired for several, says how many."""
        fired = list(card.fired[rule].values())
        sender = next((s for s in fired if s.ip == attacker_ip), fired[0])
        more = f" (fired for {len(fired)} addresses)" if len(fired) > 1 else ""
        return [line + more for line in self.by_name[rule].evidence(sender)]

    def _flush(self, card: Card) -> None:
        card.held_back = False
        incident = self._build(card)
        if incident != card.published:
            self._send(card, incident)

    def _send(self, card: Card, incident: Incident) -> None:
        card.published, card.published_at, card.held_back = incident, self.now, False
        self.publish(copy.deepcopy(incident))      # Role B gets its own copy: setting action there can't confuse ours


class Detector:
    """Role A's whole chain for one record, the same live and on a recording."""

    def __init__(self, config: dict, current_mode, recently_knocked, publish):
        """No defaults on purpose, as in Rules: live passes rules.live_mode,
        rules.live_recently_knocked and publish; a replay passes a fixed mode,
        no knocks and show."""
        self.tracker = Tracker()
        self.facts = Facts(config["local_network"])
        self.rules = Rules(config, current_mode, recently_knocked)
        self.alerts = Alerts(config, self.tracker, self.rules, self.facts, publish)
        self.forget_seconds = config["alerts"]["forget_seconds"]
        self.active: dict[str, float] = {}     # card -> the packet time of its latest probe

    def handle(self, record) -> None:
        card = record.src_mac if isinstance(record, TcpRecord) and record.direction == "in" else None
        if card is not None:
            self._forget_if_idle(card, record.time)
            self.active[card] = record.time
        event = self.tracker.update(record)
        new_fact = self.facts.update(record)
        detections = self.rules.check(event) if event is not None else []
        self.alerts.update(record.time, event, detections, new_fact)

    def forget_all(self) -> int:
        """Forget every card at once, and say how many. The operator's reset.

        The same three forgets as _forget_if_idle, so a reset leaves the detector
        exactly as a long silence would. Saved incidents, active blocks and the
        firewall are untouched: this clears only what is held in memory.
        """
        cards = set(self.active) | set(self.alerts.cards)
        for card in cards:
            self.alerts.forget(card)
            self.tracker.forget(card)
            self.rules.forget(card)
        self.active.clear()
        return len(cards)

    def _forget_if_idle(self, card: str, now: float) -> None:
        """A card that has sent us nothing for alerts.forget_seconds starts again from
        nothing: a new incident, a fresh TRW test, every port a first try.

        Only the card's own probes count as activity, by packet time, so a replay
        forgets at the same records every time. Our replies and ARP do not: the
        question is whether this machine has stopped probing us.

        The facts of A6 (which card owns which address) are deliberately kept. They
        are what the network is, not evidence of an attack, so a returning scanner is
        named at once instead of waiting for ARP again.
        """
        if self.forget_seconds <= 0:           # switched off: the behaviour before 2026-12-21
            return
        last = self.active.get(card)
        if last is None or now - last < self.forget_seconds:
            return
        self.alerts.forget(card)               # first: its last publish needs the evidence below
        self.tracker.forget(card)
        self.rules.forget(card)

    def finish(self) -> None:
        """The end of the run: publishes what is still held back."""
        self.alerts.finish()


def describe(incident: Incident) -> str:
    """Two lines for the terminal: the main fields, then the explanation."""
    parts = [incident.severity] + (["confirmed"] if incident.confirmed else [])
    parts += [incident.scan_type, "rules " + " ".join(incident.rules), f"{incident.ports_tried} ports"]
    if incident.decoy_ips:
        parts.append(f"{len(incident.decoy_ips)} decoy{'s' if len(incident.decoy_ips) != 1 else ''}")
    if incident.spoofed:
        parts.append("spoofed")
    seen = datetime.fromtimestamp(incident.last_seen).strftime("%H:%M:%S")
    return (f"incident {incident.id[:8]}: {incident.attacker_ip} ({incident.attacker_mac}) "
            f"{', '.join(parts)}, last seen {seen}\n  {incident.explanation}")


def show(incident: Incident) -> None:
    """Prints an incident. A replay publishes here, so it never reaches Role B's responder."""
    print(describe(incident), flush=True)


def publish(incident: Incident) -> None:
    """The connection point (CLAUDE.md): live, it runs whenever an incident starts or
    changes, and prints the incident. main.py's live() calls it first and then defend(),
    which saves the incident (db.save_incident) and hands it to responder.on_incident."""
    show(incident)
