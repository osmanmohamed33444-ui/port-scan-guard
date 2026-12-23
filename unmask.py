"""Unmasking: names the real attacker behind decoy and spoofed addresses. Role A.

A packet's sender address is a field the sender fills in, and nothing checks
it. On the local network the frame also carries the MAC of the network card
that sent it, and Nmap's decoys and spoofed probes all share the attacker's
card. So an incident's senders are grouped by card (card_senders), and
unmask() asks which address that card really has.

Facts say which card a local address belongs to. Both sources read our
machine's ARP table off the wire, so replay and live use the same code:
- ARP packets: each request or reply says "sender_ip is at sender_mac". This
  is what fills our ARP table.
- Our own packets: each packet our machine sends goes to the card its ARP
  table holds for that address, so it shows one entry of the table at that
  moment. Sender.reply_macs is the same thing for the replies to attempts;
  Facts takes every packet we send, such as the operator's SSH session.
The sender address of an incoming packet is never a fact: it is the claim
being tested. Addresses outside local_network are ignored: ARP doesn't cross
a router, and our packets to them would go to the router's card. Facts keeps
every card that ever claimed an address (the kernel's table keeps only the
latest one), so a conflict stays visible. It never forgets anything during a
run, even when the tracker forgets an idle machine: which card owns which
address describes the network, not an attack.

Naming:
- A card's own address is the one address the facts pair with it one-to-one:
  the card has that address only, and the address belongs to that card only.
  Anything else (no facts, two addresses on one card, or one address on two
  cards, as in ARP spoofing) is contested, and nobody is blamed on it.
- The real attacker is the card's own address when the probes used it (T3,
  T7), or when they claimed another local address, which proves the card
  forges addresses (T8). Outside addresses alone prove nothing: a router
  passing on others' traffic looks the same.
- Otherwise attacker_ip is None. A7 then writes "unknown" into the Incident
  and never confirms it, so Fight back never acts on it.
- decoy_ips: when the attacker is named, every other address the probes
  claimed; when nobody is named, only those that belong to another card, the
  only ones known to be fake. spoofed: a claimed address belongs to another
  card; it is never blamed.

Like rules.scan_type, unmask() keeps nothing: it reads the facts and the
tracker as they are now, so it is worked out again whenever it is needed.

Usage: python unmask.py recordings/t7_decoy.pcap
(prints the result for every card that sent attempts, whether or not a rule fired)
"""
import ipaddress
import sys
from dataclasses import dataclass

from capture import ArpRecord, TcpRecord, load_config
from replay import read_records
from tracker import Sender, Tracker

ARP = "ARP"                    # where a fact came from, as the explanation says it
OUR_PACKETS = "our packets"
SPOOFING = "possible ARP spoofing, so no address is blamed"


def by_address(ip: str):
    """Sort key: addresses in number order (9.0.0.1 before 10.0.0.1)."""
    return ipaddress.ip_address(ip)


class Facts:
    """Which card each local address belongs to, from ARP and from our own packets."""

    def __init__(self, local_network: str):
        self.network = ipaddress.ip_network(local_network)
        self.cards: dict[str, dict[str, set[str]]] = {}    # address -> card -> how we know
        self.addresses: dict[str, set[str]] = {}           # card -> its addresses

    def local(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in self.network

    def update(self, record) -> bool:
        """Called with every record, live or replay, before unmask() looks at the facts.
        True when the record taught something new (A7 then checks the unmasking again)."""
        if isinstance(record, ArpRecord):
            return self.add(record.sender_ip, record.sender_mac, ARP)
        if isinstance(record, TcpRecord) and record.direction == "out":
            return self.add(record.dst_ip, record.dst_mac, OUR_PACKETS)
        return False

    def add(self, ip: str, mac: str, source: str) -> bool:
        if not self.local(ip):
            return False       # outside addresses, and ARP probes, which claim 0.0.0.0
        sources = self.cards.setdefault(ip, {}).setdefault(mac, set())
        if source in sources:
            return False
        sources.add(source)
        self.addresses.setdefault(mac, set()).add(ip)
        return True

    def cards_of(self, ip: str) -> dict[str, set[str]]:
        """Every card this address belongs to, and how we know ("ARP", "our packets")."""
        return self.cards.get(ip, {})

    def own_address(self, mac: str) -> str | None:
        """The address paired one-to-one with this card, or None."""
        addresses = self.addresses.get(mac, set())
        if len(addresses) != 1:
            return None
        [ip] = addresses
        return ip if set(self.cards[ip]) == {mac} else None


@dataclass(frozen=True)
class Unmasked:
    attacker_ip: str | None        # the real attacker; None when no address can be named safely
    attacker_mac: str              # the card that sent the probes
    decoy_ips: tuple[str, ...]     # in address order
    spoofed: bool                  # a claimed address belongs to another card
    text: str                      # for the incident's explanation


def card_senders(tracker: Tracker, mac: str) -> list[Sender]:
    """Every tracker sender behind one card: the senders of one incident."""
    return [s for s in tracker.senders.values() if s.mac == mac]


def unmask(mac: str, senders: list[Sender], facts: Facts) -> Unmasked:
    """The real attacker behind one card's senders (see the module text)."""
    claimed = sorted({s.ip for s in senders}, key=by_address)
    spoofed = [ip for ip in claimed if set(facts.cards_of(ip)) - {mac}]
    own = facts.own_address(mac)
    if own is not None and (own in claimed or any(facts.local(ip) for ip in claimed)):
        attacker, decoys = own, [ip for ip in claimed if ip != own]
        text = named_text(mac, own, claimed, decoys, facts)
    else:
        attacker, decoys = None, spoofed
        text = "real attacker unknown: " + unknown_text(mac, own, claimed, facts)
    if spoofed:
        text += "; spoofed: " + ", ".join(belongs_text(ip, mac, facts) for ip in spoofed)
    return Unmasked(attacker, mac, tuple(decoys), bool(spoofed), text)


def sources_text(sources) -> str:
    return ", ".join(sorted(sources))      # "ARP", "our packets" or "ARP, our packets"


def named_text(mac: str, own: str, claimed: list, decoys: list, facts: Facts) -> str:
    head = f"real attacker {own}"
    if decoys:
        head += f", hiding behind {len(decoys)} decoy{'s' if len(decoys) != 1 else ''}"
    where = "the probes" if len(claimed) == 1 else f"all {len(claimed)} addresses"
    return (f"{head}: {where} came from card {mac}, which is {own} "
            f"({sources_text(facts.cards_of(own)[mac])})")


def unknown_text(mac: str, own: str | None, claimed: list, facts: Facts) -> str:
    """Why no address is named."""
    if own is not None:        # the card's address is known, but the probes claimed only outside addresses
        return (f"the probes came from card {mac} ({own}) but claimed only {len(claimed)} "
                f"address{'es' if len(claimed) != 1 else ''} outside {facts.network}, which no "
                f"card can be tied to; a router passing on others' traffic looks the same, "
                f"so {own} is not blamed")
    addresses = sorted(facts.addresses.get(mac, ()), key=by_address)
    if not addresses:
        return f"the probes came from card {mac}, but no ARP from it and none of our packets went to it"
    if len(addresses) > 1:
        return f"card {mac} has {len(addresses)} addresses ({', '.join(addresses)}): {SPOOFING}"
    [ip] = addresses
    cards = sorted(facts.cards_of(ip))
    return f"{ip} belongs to {len(cards)} cards ({', '.join(cards)}): {SPOOFING}"


def belongs_text(ip: str, mac: str, facts: Facts) -> str:
    """The other cards a claimed address belongs to, and how we know."""
    others = [f"card {card} ({sources_text(sources)})"
              for card, sources in sorted(facts.cards_of(ip).items()) if card != mac]
    return f"{ip} belongs to {' and '.join(others)}"


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python unmask.py <file.pcap>")
    config = load_config()
    tracker, facts = Tracker(), Facts(config["local_network"])
    for record in read_records(sys.argv[1], config["protected_ip"], config["knock"]["udp_port"]):
        tracker.update(record)
        facts.update(record)
    for mac in dict.fromkeys(s.mac for s in tracker.senders.values()):    # in order of first attempt
        u = unmask(mac, card_senders(tracker, mac), facts)
        print(f"card {mac}: attacker {u.attacker_ip or 'unknown'}, "
              f"decoys {', '.join(u.decoy_ips) or 'none'}, spoofed {u.spoofed}")
        print(f"  {u.text}")
