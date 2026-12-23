"""Tests for alerts.forget_seconds: a card that goes quiet is forgotten (2026-12-21).

Before this, nothing was ever forgotten during a run: an R3 decision was final, every
port kept its first answer, and one incident per card lasted until the program stopped.
An attacker whose block had expired could never be blocked again without a restart.

Now a card that sends nothing for alerts.forget_seconds is dropped from the tracker,
the rules and the incidents, so its next probe starts again from nothing. The facts of
A6 (which card owns which address) are deliberately kept.
"""
import copy

from alerts import Detector
from lab import CONFIG, KALI_IP, KALI_MAC, PROTECTED, WINDOWS_MAC
from test_alerts import ARP_KALI, answer, closed, probe, quiet

FORGET = CONFIG["alerts"]["forget_seconds"]
SCAN_PORTS = [1, 2, 3, 4]          # four closed first tries: TRW reaches 256 and fires


def run(records, forget_seconds=FORGET, mode="watch"):
    """Feeds the records to a fresh Detector with this forget_seconds.
    Returns (the incidents published, the detector), so a test can look inside."""
    config = copy.deepcopy(CONFIG)
    config["alerts"]["forget_seconds"] = forget_seconds
    published = []
    detector = Detector(config, lambda: mode, lambda ip: False, publish=published.append)
    for record in records:
        detector.handle(record)
    detector.finish()
    return published, detector


def scan(start, ports=SCAN_PORTS):
    """A small scan from Kali's card that confirms on TRW alone."""
    return closed(ports, start=start)


def two_scans(gap, ports=(1, 2, 3, 4), later=(5, 6, 7, 8)):
    """One scan, then silence of `gap` seconds, then another at different ports."""
    return [ARP_KALI, *scan(0.0, list(ports)), *scan(gap, list(later))]


# --- the incident boundary ---

def test_a_long_gap_starts_a_new_incident():
    published, _ = run(two_scans(FORGET + 10))
    ids = [i.id for i in published]
    assert len(set(ids)) == 2, "the returning scan should get an incident of its own"


def test_a_short_gap_keeps_one_incident():
    published, _ = run(two_scans(FORGET - 10))
    assert len({i.id for i in published}) == 1, "still the same attacker, still one incident"


def test_the_gap_is_measured_from_the_cards_last_probe():
    """From its last probe, not from when its incident started. Exactly
    forget_seconds of silence is enough; a quarter of a second less is not."""
    last_probe = (len(SCAN_PORTS) - 1) * 0.25      # closed() steps a quarter second
    just_over, _ = run(two_scans(last_probe + FORGET))
    just_under, _ = run(two_scans(last_probe + FORGET - 0.25))
    assert len({i.id for i in just_over}) == 2
    assert len({i.id for i in just_under}) == 1


def test_the_returning_scan_is_detected_again():
    """The point of the change: TRW decides again, so Fight back may block again."""
    published, _ = run(two_scans(FORGET + 10))
    second = [i for i in published if i.id == published[-1].id]
    assert "R3" in second[-1].rules
    assert second[-1].confirmed, "a new incident, confirmed on its own evidence"


def test_the_new_incident_starts_its_own_clock():
    published, _ = run(two_scans(FORGET + 10))
    first, second = published[0], published[-1]
    assert second.first_seen >= first.first_seen + FORGET
    assert second.ports_tried == len(SCAN_PORTS), "it counts only its own ports, not the old ones"


def test_the_last_update_is_published_before_the_card_is_forgotten():
    """A change waiting for update_seconds must not be lost when the card is dropped."""
    records = [ARP_KALI, *scan(0.0), *closed([9], start=1.0),      # port 9 only grows counts
               *scan(FORGET + 10, [5, 6, 7, 8])]
    published, _ = run(records)
    first_id = published[0].id
    last_of_first = [i for i in published if i.id == first_id][-1]
    assert last_of_first.ports_tried == 5, "the held-back fifth port should still be published"


# --- what counts as activity ---

def test_our_own_replies_do_not_keep_a_card_alive():
    """Only what the card sends us counts: our answers are not its activity."""
    records = [ARP_KALI, *scan(0.0),
               answer(1, FORGET / 2),                               # our packet, mid-gap
               *scan(FORGET + 10, [5, 6, 7, 8])]
    published, _ = run(records)
    assert len({i.id for i in published}) == 2


def test_another_machine_does_not_keep_a_card_alive():
    records = [ARP_KALI, *scan(0.0),
               quiet(FORGET / 2),                                   # the operator's SSH session
               *scan(FORGET + 10, [5, 6, 7, 8])]
    published, _ = run(records)
    kali = [i for i in published if i.attacker_mac == KALI_MAC]
    assert len({i.id for i in kali}) == 2


# --- the switch, and the old behaviour ---

def test_zero_forget_seconds_never_forgets():
    """0 restores the behaviour the A8 measurements were made with."""
    published, _ = run(two_scans(FORGET + 10), forget_seconds=0)
    assert len({i.id for i in published}) == 1
    assert published[-1].ports_tried == 8, "one incident holding both scans"


# --- the state really is dropped ---

def test_the_tracker_forgets_the_cards_senders_and_connections():
    _, detector = run(two_scans(FORGET + 10))
    ports = {p for (ip, mac), sender in detector.tracker.senders.items()
             if mac == KALI_MAC for p in sender.ports}
    assert ports == {5, 6, 7, 8}, "only the second scan's ports are still tracked"


def test_the_rules_forget_the_card():
    """Eight probes were sent in all, but the rules only know about the second four."""
    _, detector = run(two_scans(FORGET + 10))
    assert detector.rules.attempts[(KALI_IP, KALI_MAC)] == 4
    assert detector.rules.r3.senders[(KALI_IP, KALI_MAC)].closed == 4, "TRW counted again from 1"


def test_the_attacker_is_still_named_without_a_second_arp():
    """The A6 facts are kept on purpose: who owns which address is not attack evidence."""
    published, _ = run(two_scans(FORGET + 10))
    assert published[-1].attacker_ip == KALI_IP


def test_forget_leaves_other_cards_alone():
    """One quiet card is dropped; a different card's state is untouched."""
    records = [ARP_KALI, *scan(0.0), *scan(FORGET + 10, [5, 6, 7, 8])]
    _, detector = run(records)
    detector.tracker.forget("00:00:00:00:00:00")
    assert any(mac == KALI_MAC for _, mac in detector.tracker.senders)
