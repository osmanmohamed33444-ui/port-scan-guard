"""Tests for unmask.py: the recordings (see recordings/README.md), then hand-made records."""
from functools import cache

import pytest

from capture import ArpRecord, TcpRecord
from lab import (CONFIG, KALI_IP, KALI_MAC, PROTECTED, T7_DECOYS, UBUNTU_MAC, WINDOWS_IP,
                 WINDOWS_MAC, recording)
from rules import Rules
from tracker import Tracker
from unmask import SPOOFING, Facts, card_senders, unmask

ALL_RECORDINGS = ["t1_web.pcap", "t2_ssh.pcap", "t3_syn.pcap", "t4_connect.pcap",
                  "t5_null.pcap", "t5_fin.pcap", "t5_xmas.pcap", "t6_slow.pcap",
                  "t7_decoy.pcap", "t8_spoof.pcap", "t9_repeat.pcap"]
SCANS = ALL_RECORDINGS[2:]
LAB = {KALI_MAC: KALI_IP, WINDOWS_MAC: WINDOWS_IP, UBUNTU_MAC: PROTECTED}    # card -> its address
WINDOWS_SPOOFED = "; spoofed: 192.168.56.1 belongs to card 0a:00:27:00:00:02 (ARP, our packets)"
# The start of ARP spoofing: Kali's card says "192.168.56.1 (Windows) is at 08:00:27:f6:ba:fa"
FORGED = ArpRecord(0.0, "reply", KALI_MAC, WINDOWS_IP, PROTECTED)


def follow(records):
    """A new tracker and new facts, fed with the records in order."""
    tracker, facts = Tracker(), Facts(CONFIG["local_network"])
    for record in records:
        tracker.update(record)
        facts.update(record)
    return tracker, facts


@cache
def followed(name):
    """follow() on a whole recording, once per test run (unmask() changes nothing)."""
    return follow(recording(name))


def kali_card(tracker, facts):
    return unmask(KALI_MAC, card_senders(tracker, KALI_MAC), facts)


def without_kalis_arp(name):
    return [r for r in recording(name) if not (isinstance(r, ArpRecord) and r.sender_mac == KALI_MAC)]


# --- the recordings: where the facts come from ---

def test_t1_and_t2_have_no_arp_and_our_packets_are_enough():
    for name in ["t1_web.pcap", "t2_ssh.pcap"]:
        assert not any(isinstance(r, ArpRecord) for r in recording(name)), name
    facts = followed("t1_web.pcap")[1]
    assert facts.cards_of(KALI_IP) == {KALI_MAC: {"our packets"}}         # our answers to the 50 visits
    assert facts.cards_of(WINDOWS_IP) == {WINDOWS_MAC: {"our packets"}}   # the operator's SSH session
    assert facts.own_address(KALI_MAC) == KALI_IP
    assert followed("t2_ssh.pcap")[1].own_address(WINDOWS_MAC) == WINDOWS_IP


@pytest.mark.parametrize("name", ALL_RECORDINGS)
def test_every_card_has_its_one_lab_address(name):
    facts = followed(name)[1]
    assert facts.addresses
    for mac, addresses in facts.addresses.items():
        assert addresses == {LAB[mac]}, (name, mac)
        assert facts.own_address(mac) == LAB[mac], (name, mac)


# --- the recordings: who is named ---

@pytest.mark.parametrize("name", ["t3_syn.pcap", "t4_connect.pcap", "t5_null.pcap", "t5_fin.pcap",
                                  "t5_xmas.pcap", "t6_slow.pcap", "t9_repeat.pcap"])
def test_kali_scanning_as_itself_is_named(name):
    u = kali_card(*followed(name))
    assert (u.attacker_ip, u.attacker_mac, u.decoy_ips, u.spoofed) == (KALI_IP, KALI_MAC, (), False)
    assert u.text == ("real attacker 192.168.56.20: the probes came from card 08:00:27:f6:ba:fa, "
                      "which is 192.168.56.20 (ARP, our packets)")


def test_t7_real_attacker_behind_ten_decoys():
    tracker, facts = followed("t7_decoy.pcap")
    u = kali_card(tracker, facts)
    assert (u.attacker_ip, u.attacker_mac, u.decoy_ips, u.spoofed) == (KALI_IP, KALI_MAC, T7_DECOYS, False)
    assert u.text == ("real attacker 192.168.56.20, hiding behind 10 decoys: all 11 addresses came "
                      "from card 08:00:27:f6:ba:fa, which is 192.168.56.20 (ARP, our packets)")
    assert not any(facts.local(ip) for ip in T7_DECOYS)    # all outside, one of them multicast


def test_t8_spoofed_windows_is_not_blamed():
    tracker, facts = followed("t8_spoof.pcap")
    assert facts.cards_of(KALI_IP) == {KALI_MAC: {"ARP"}}      # only Kali's ARP request: we sent nothing to .20
    assert facts.cards_of(WINDOWS_IP) == {WINDOWS_MAC: {"ARP", "our packets"}}
    u = kali_card(tracker, facts)
    assert (u.attacker_ip, u.attacker_mac, u.decoy_ips, u.spoofed) == (KALI_IP, KALI_MAC, (WINDOWS_IP,), True)
    assert u.text == ("real attacker 192.168.56.20, hiding behind 1 decoy: the probes came from card "
                      "08:00:27:f6:ba:fa, which is 192.168.56.20 (ARP)" + WINDOWS_SPOOFED)


def test_t8_without_kalis_arp_nobody_is_named():
    u = kali_card(*follow(without_kalis_arp("t8_spoof.pcap")))
    assert (u.attacker_ip, u.attacker_mac, u.decoy_ips, u.spoofed) == (None, KALI_MAC, (WINDOWS_IP,), True)
    assert u.text == ("real attacker unknown: the probes came from card 08:00:27:f6:ba:fa, but no ARP "
                      "from it and none of our packets went to it" + WINDOWS_SPOOFED)


@pytest.mark.parametrize("name", ALL_RECORDINGS)
def test_no_card_is_blamed_for_an_address_of_another_card(name):
    tracker, facts = followed(name)
    for mac in {s.mac for s in tracker.senders.values()}:
        u = unmask(mac, card_senders(tracker, mac), facts)
        assert u.attacker_ip is not None, (name, mac)          # in the lab recordings, every card is named
        assert u.attacker_ip not in u.decoy_ips, (name, mac)
        assert set(facts.cards_of(u.attacker_ip)) == {mac}, (name, mac)


def fields(u):
    return u.attacker_ip, u.attacker_mac, u.decoy_ips, u.spoofed


@pytest.mark.parametrize("name", SCANS)
def test_fields_are_already_final_when_each_rule_fires(name):
    """The text can still gain a source later, so A7 publishes again: in T5, R2 fires on the
    first probe, before our first RST adds "our packets"; in T8, Windows' ARP reply comes 5 s in."""
    tracker, facts = Tracker(), Facts(CONFIG["local_network"])
    rules = Rules(CONFIG, current_mode=lambda: "watch", recently_knocked=lambda ip: False)
    when_fired = []
    for record in recording(name):
        event = tracker.update(record)
        facts.update(record)
        if event is not None:
            when_fired += [fields(unmask(d.sender.mac, card_senders(tracker, d.sender.mac), facts))
                           for d in rules.check(event)]
    assert when_fired
    assert set(when_fired) == {fields(kali_card(tracker, facts))}


def test_replaying_twice_gives_the_same_result():
    assert kali_card(*follow(recording("t7_decoy.pcap"))) == kali_card(*follow(recording("t7_decoy.pcap")))


# --- the recordings, with conflicting or missing evidence ---

def test_forged_arp_in_t3_kali_is_not_named_even_as_itself():
    u = kali_card(*follow((FORGED, *recording("t3_syn.pcap"))))
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (None, (), False)
    assert u.text == ("real attacker unknown: card 08:00:27:f6:ba:fa has 2 addresses "
                      f"(192.168.56.1, 192.168.56.20): {SPOOFING}")


def test_forged_arp_in_t8_nobody_is_named():
    u = kali_card(*follow((FORGED, *recording("t8_spoof.pcap"))))
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (None, (WINDOWS_IP,), True)
    assert u.text == ("real attacker unknown: card 08:00:27:f6:ba:fa has 2 addresses "
                      f"(192.168.56.1, 192.168.56.20): {SPOOFING}{WINDOWS_SPOOFED}")


def test_forged_arp_in_t8_without_kalis_own_arp():
    u = kali_card(*follow((FORGED, *without_kalis_arp("t8_spoof.pcap"))))
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (None, (WINDOWS_IP,), True)
    assert u.text == ("real attacker unknown: 192.168.56.1 belongs to 2 cards "
                      f"(08:00:27:f6:ba:fa, 0a:00:27:00:00:02): {SPOOFING}{WINDOWS_SPOOFED}")


def test_t7_with_only_the_outside_decoys_nobody_is_named():
    """Every packet to or from 192.168.56.20 removed: the probes claim only outside addresses."""
    records = [r for r in recording("t7_decoy.pcap")
               if not (isinstance(r, TcpRecord) and KALI_IP in (r.src_ip, r.dst_ip))]
    tracker, facts = follow(records)
    assert facts.own_address(KALI_MAC) == KALI_IP             # ARP still says so
    u = kali_card(tracker, facts)
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (None, (), False)
    assert u.text == ("real attacker unknown: the probes came from card 08:00:27:f6:ba:fa "
                      "(192.168.56.20) but claimed only 10 addresses outside 192.168.56.0/24, which no "
                      "card can be tied to; a router passing on others' traffic looks the same, so "
                      "192.168.56.20 is not blamed")


# --- hand-made records ---

ROUTER_MAC = "02:00:00:00:00:fe"    # an invented router card


def arp(ip, mac, op="reply"):
    """An ARP packet from card mac saying: ip is at mac."""
    return ArpRecord(1.0, op, mac, ip, PROTECTED)


def ours(ip, mac):
    """A packet our machine sent to address ip; it went to card mac."""
    return TcpRecord(1.0, UBUNTU_MAC, mac, PROTECTED, ip, 80, 5555, "RA", "out")


def probe(ip, mac, port=80):
    """A SYN from card mac, claiming address ip."""
    return TcpRecord(1.0, mac, UBUNTU_MAC, ip, PROTECTED, 5555, port, "S", "in")


def card(*records, mac=KALI_MAC):
    tracker, facts = follow(records)
    return unmask(mac, card_senders(tracker, mac), facts)


def test_arp_and_our_packets_are_facts_probes_are_not():
    facts = follow([arp(KALI_IP, KALI_MAC, op="request"), ours(WINDOWS_IP, WINDOWS_MAC),
                    probe(WINDOWS_IP, KALI_MAC)])[1]
    assert facts.cards_of(KALI_IP) == {KALI_MAC: {"ARP"}}
    # the probe claims 192.168.56.1 from Kali's card: that is the claim being tested, not a fact
    assert facts.cards_of(WINDOWS_IP) == {WINDOWS_MAC: {"our packets"}}


def test_update_says_when_it_learns_something_new():
    facts = Facts(CONFIG["local_network"])
    assert facts.update(arp(KALI_IP, KALI_MAC)) is True
    assert facts.update(arp(KALI_IP, KALI_MAC, op="request")) is False   # the same fact again
    assert facts.update(ours(KALI_IP, KALI_MAC)) is True                  # the same pair, another source
    assert facts.update(probe(KALI_IP, KALI_MAC)) is False                # an incoming packet is never a fact
    assert facts.update(arp("8.8.8.8", KALI_MAC)) is False                # nor an outside address


def test_arp_probes_and_outside_addresses_give_no_facts():
    facts = follow([arp("0.0.0.0", KALI_MAC, op="request"),   # an ARP probe
                    arp("8.8.8.8", KALI_MAC),                  # a forged claim for an outside address
                    ours("8.8.8.8", ROUTER_MAC)])[1]           # our packet to it goes to the router's card
    assert facts.cards == {} and facts.addresses == {}


def test_a_forged_arp_never_gets_an_outside_address_named():
    u = card(arp("8.8.8.8", KALI_MAC), probe("8.8.8.8", KALI_MAC))
    assert u.attacker_ip is None


def test_a_free_local_address_is_a_decoy_but_not_spoofed():
    """No card has 192.168.56.77, so Kali's card claiming it forges it, but no one else is involved."""
    u = card(arp(KALI_IP, KALI_MAC, op="request"), probe("192.168.56.77", KALI_MAC))
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (KALI_IP, ("192.168.56.77",), False)
    assert u.text == ("real attacker 192.168.56.20, hiding behind 1 decoy: the probes came from card "
                      "08:00:27:f6:ba:fa, which is 192.168.56.20 (ARP)")


def test_the_admin_as_a_decoy_is_spoofed_and_not_blamed():
    """nmap -D 192.168.56.1,ME: probes from Kali's card claiming both addresses."""
    u = card(ours(WINDOWS_IP, WINDOWS_MAC), arp(KALI_IP, KALI_MAC, op="request"),
             probe(WINDOWS_IP, KALI_MAC), probe(KALI_IP, KALI_MAC), ours(KALI_IP, KALI_MAC))
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (KALI_IP, (WINDOWS_IP,), True)
    assert u.text == ("real attacker 192.168.56.20, hiding behind 1 decoy: all 2 addresses came from "
                      "card 08:00:27:f6:ba:fa, which is 192.168.56.20 (ARP, our packets); spoofed: "
                      "192.168.56.1 belongs to card 0a:00:27:00:00:02 (our packets)")


def test_the_admins_card_and_a_spoofer_of_its_address_stay_apart():
    records = [probe(WINDOWS_IP, WINDOWS_MAC, port=22), ours(WINDOWS_IP, WINDOWS_MAC),   # the admin's login
               arp(KALI_IP, KALI_MAC, op="request"), probe(WINDOWS_IP, KALI_MAC, port=23)]
    admin, spoofer = card(*records, mac=WINDOWS_MAC), card(*records)
    assert (admin.attacker_ip, admin.decoy_ips, admin.spoofed) == (WINDOWS_IP, (), False)
    assert (spoofer.attacker_ip, spoofer.decoy_ips, spoofer.spoofed) == (KALI_IP, (WINDOWS_IP,), True)


@pytest.mark.parametrize("records, reason", [
    ([probe(KALI_IP, KALI_MAC)],                             # no facts about Kali's card at all
     "the probes came from card 08:00:27:f6:ba:fa, but no ARP from it and none of our packets went to it"),
    ([arp(KALI_IP, KALI_MAC), arp("192.168.56.21", KALI_MAC), probe(KALI_IP, KALI_MAC)],
     f"card 08:00:27:f6:ba:fa has 2 addresses (192.168.56.20, 192.168.56.21): {SPOOFING}"),
    ([arp(KALI_IP, KALI_MAC), arp(KALI_IP, WINDOWS_MAC), probe("192.168.56.77", KALI_MAC)],
     f"192.168.56.20 belongs to 2 cards (08:00:27:f6:ba:fa, 0a:00:27:00:00:02): {SPOOFING}"),
    ([arp(KALI_IP, KALI_MAC), probe("8.8.8.8", KALI_MAC), probe("1.2.3.4", KALI_MAC)],
     "the probes came from card 08:00:27:f6:ba:fa (192.168.56.20) but claimed only 2 addresses "
     "outside 192.168.56.0/24, which no card can be tied to; a router passing on others' traffic "
     "looks the same, so 192.168.56.20 is not blamed"),
])
def test_nobody_is_named(records, reason):
    u = card(*records)
    assert (u.attacker_ip, u.decoy_ips, u.spoofed) == (None, (), False)
    assert u.text == f"real attacker unknown: {reason}"
