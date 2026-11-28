"""Tests for tracker.py, checked against recordings/README.md."""
from collections import Counter

from capture import TcpRecord
from lab import KALI_IP, KALI_MAC, PROTECTED, UBUNTU_MAC, WINDOWS_IP, WINDOWS_MAC, recording
from tracker import Tracker, probe_kind, summary

ALL_RECORDINGS = ["t1_web.pcap", "t2_ssh.pcap", "t3_syn.pcap", "t4_connect.pcap",
                  "t5_null.pcap", "t5_fin.pcap", "t5_xmas.pcap", "t6_slow.pcap",
                  "t7_decoy.pcap", "t8_spoof.pcap", "t9_repeat.pcap"]


def track(name):
    """Feeds a recording to a new tracker; returns the tracker and the events by kind."""
    tracker = Tracker()
    events = Counter()
    for record in recording(name):
        event = tracker.update(record)
        if event is not None:
            events[event.kind] += 1
    return tracker, events


def results(sender):
    return Counter(p.result for p in sender.ports.values())


KALI = (KALI_IP, KALI_MAC)
WINDOWS = (WINDOWS_IP, WINDOWS_MAC)


# --- recordings ---

def test_t1_web_visits_are_one_open_port():
    tracker, _ = track("t1_web.pcap")
    port = tracker.senders[KALI].ports[8080]
    assert list(tracker.senders[KALI].ports) == [8080]
    assert (port.result, port.tries, port.reaction) == ("open", 50, "ACK")


def test_t2_login_ending_with_rst_is_not_a_failure():
    tracker, _ = track("t2_ssh.pcap")
    windows = tracker.senders[WINDOWS]
    assert list(windows.ports) == [22]
    assert (windows.ports[22].result, windows.ports[22].reaction) == ("open", "ACK")
    assert windows.reply_macs == {WINDOWS_MAC}


def test_t3_syn_scan():
    tracker, _ = track("t3_syn.pcap")
    kali = tracker.senders[KALI]
    assert len(kali.ports) == 1000
    assert {p.probe for p in kali.ports.values()} == {"SYN"}
    assert results(kali) == {"closed": 999, "open": 1}
    assert (kali.ports[22].result, kali.ports[22].reaction) == ("open", "RST")


def test_t4_first_reaction_wins():
    tracker, _ = track("t4_connect.pcap")
    kali = tracker.senders[KALI]
    assert results(kali) == {"closed": 999, "open": 1}
    assert kali.ports[22].reaction == "ACK"     # the RST 14 ms later is ignored


def test_t5_stealth_probes():
    for name, kind in [("t5_null.pcap", "NULL"), ("t5_fin.pcap", "FIN"), ("t5_xmas.pcap", "XMAS")]:
        tracker, _ = track(name)
        kali = tracker.senders[KALI]
        assert len(kali.ports) == 1000, name
        assert {p.probe for p in kali.ports.values()} == {kind}, name
        assert results(kali) == {"closed": 999, None: 1}, name
        assert (kali.ports[22].result, kali.ports[22].tries) == (None, 2), name


def test_t6_repeats_give_no_second_answer():
    tracker, events = track("t6_slow.pcap")
    kali = tracker.senders[KALI]
    assert len(kali.ports) == 22
    assert results(kali) == {"closed": 20, "open": 2}
    assert kali.ports[21].tries == 3
    assert events["answer"] == 22               # one per port, though 24 answers were sent
    assert events["attempt"] == 24


def test_t7_decoys_share_kali_mac_and_get_no_answer():
    tracker, _ = track("t7_decoy.pcap")
    assert len(tracker.senders) == 11
    assert {mac for _, mac in tracker.senders} == {KALI_MAC}
    for (ip, _), sender in tracker.senders.items():
        assert len(sender.ports) == 1000
        if ip == KALI_IP:
            assert results(sender) == {"closed": 999, "open": 1}
        else:
            assert results(sender) == {None: 1000}
            assert sender.reply_macs == set()


def test_t8_spoofed_sender_and_where_replies_went():
    tracker, events = track("t8_spoof.pcap")
    assert list(tracker.senders) == [(WINDOWS_IP, KALI_MAC)]     # never Windows' own MAC
    spoofed = tracker.senders[(WINDOWS_IP, KALI_MAC)]
    assert results(spoofed) == {"closed": 29, "open": 1}
    assert (spoofed.ports[22].result, spoofed.ports[22].reaction) == ("open", None)
    assert spoofed.reply_macs == {WINDOWS_MAC}                   # shows the spoofing without ARP
    assert events["answer"] == 30                                # the 4 extra SYN-ACKs give none


def test_t9_four_runs_one_answer_per_port():
    tracker, events = track("t9_repeat.pcap")
    kali = tracker.senders[KALI]
    assert len(kali.ports) == 1000
    assert {p.tries for p in kali.ports.values()} == {4}
    assert results(kali) == {"closed": 999, "open": 1}
    assert events["answer"] == 1000
    assert events["attempt"] == 4000


def test_operator_session_is_never_a_sender():
    for name in ALL_RECORDINGS:
        tracker, _ = track(name)
        has_windows = WINDOWS in tracker.senders
        assert has_windows == (name == "t2_ssh.pcap"), name


def test_same_records_give_the_same_state():
    first, _ = track("t6_slow.pcap")
    second, _ = track("t6_slow.pcap")
    assert summary(first) == summary(second)


# --- hand-made records ---

def incoming(flags, sport=5555, dport=80, time=1.0, mac=KALI_MAC):
    return TcpRecord(time, mac, UBUNTU_MAC, KALI_IP, PROTECTED, sport, dport, flags, "in")


def reply(flags, sport=80, dport=5555, time=1.1, mac=KALI_MAC):
    return TcpRecord(time, UBUNTU_MAC, mac, PROTECTED, KALI_IP, sport, dport, flags, "out")


def test_probe_kinds():
    assert probe_kind("S") == probe_kind("SEC") == "SYN"     # ECN letters don't matter
    assert probe_kind("") == "NULL"
    assert probe_kind("F") == "FIN"
    assert probe_kind("FPU") == "XMAS"
    for flags in ["SA", "A", "PA", "FA", "R", "RA"]:
        assert probe_kind(flags) is None, flags


def test_ecn_syn_is_an_attempt():
    event = Tracker().update(incoming("SEC"))
    assert (event.kind, event.first_try, event.probe) == ("attempt", True, "SYN")


def test_each_attempt_event_carries_its_own_kind():
    tracker = Tracker()
    first = tracker.update(incoming("S", sport=5555))
    second = tracker.update(incoming("F", sport=6666, time=2.0))
    assert (first.probe, first.first_try) == ("SYN", True)
    assert (second.probe, second.first_try) == ("FIN", False)
    assert tracker.senders[KALI].ports[80].probe == "SYN"


def test_our_rst_without_an_attempt_creates_nothing():
    tracker = Tracker()
    assert tracker.update(reply("RA")) is None
    assert tracker.senders == {}


def test_reply_to_another_source_port_does_not_match():
    tracker = Tracker()
    tracker.update(incoming("S", sport=5555))
    assert tracker.update(reply("RA", dport=6666)) is None
    assert tracker.senders[KALI].ports[80].result is None


def test_late_rst_in_a_completed_connection_changes_nothing():
    tracker = Tracker()
    tracker.update(incoming("S"))
    tracker.update(reply("SA"))
    assert tracker.update(incoming("A", time=1.2)).kind == "reaction"
    assert tracker.update(incoming("RA", time=9.0)) is None
    port = tracker.senders[KALI].ports[80]
    assert (port.result, port.reaction) == ("open", "ACK")


def test_first_reaction_rst_ack_counts_as_rst():
    tracker = Tracker()
    tracker.update(incoming("S"))
    tracker.update(reply("SA"))
    assert tracker.update(incoming("RA", time=1.2)).kind == "reaction"
    assert tracker.senders[KALI].ports[80].reaction == "RST"


def test_no_reaction_before_our_syn_ack():
    tracker = Tracker()
    tracker.update(incoming("S"))
    assert tracker.update(incoming("R", time=1.05)) is None
    assert tracker.senders[KALI].ports[80].reaction is None


def test_reaction_must_come_from_the_same_mac():
    tracker = Tracker()
    tracker.update(incoming("S"))
    tracker.update(reply("SA"))
    assert tracker.update(incoming("A", time=1.2, mac=WINDOWS_MAC)) is None
    assert tracker.senders[KALI].ports[80].reaction is None


def test_same_address_two_macs_are_two_senders():
    tracker = Tracker()
    tracker.update(incoming("S", dport=22, mac=WINDOWS_MAC))
    tracker.update(incoming("S", dport=23, mac=KALI_MAC))
    assert list(tracker.senders[(KALI_IP, WINDOWS_MAC)].ports) == [22]
    assert list(tracker.senders[(KALI_IP, KALI_MAC)].ports) == [23]
