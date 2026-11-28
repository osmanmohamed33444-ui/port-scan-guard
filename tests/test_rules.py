"""Tests for rules.py: hand-made attempts, then the recordings (see recordings/README.md)."""
import copy
from functools import cache

import pytest

import knock_checker
import modes
import rules
from capture import TcpRecord
from lab import CONFIG, KALI_IP, KALI_MAC, PROTECTED, UBUNTU_MAC, WINDOWS_IP, WINDOWS_MAC, recording
from rules import Rules
from tracker import Tracker


class Run:
    """A tracker and the rules, fed with hand-made records."""

    def __init__(self, mode="watch", knocked=(), config=CONFIG):
        self.tracker = Tracker()
        self.rules = Rules(config, current_mode=lambda: mode,
                           recently_knocked=lambda ip: ip in knocked)
        self.detections = []

    def feed(self, record):
        event = self.tracker.update(record)
        found = self.rules.check(event) if event is not None else []
        self.detections.extend(found)
        return found

    def attempt(self, port, time, flags="S", sport=40000, mac=KALI_MAC, ip=KALI_IP):
        return self.feed(TcpRecord(time, mac, UBUNTU_MAC, ip, PROTECTED,
                                   sport, port, flags, "in"))

    def packet(self, port, time, flags, sport=40000):
        """Any other packet from the sender in a connection: ACK, data, RST or FIN."""
        return self.attempt(port, time, flags, sport)

    def answer(self, port, time, flags="RA", sport=40000, mac=KALI_MAC):
        """Our reply; mac is the card it goes to (another card when the sender is spoofed)."""
        return self.feed(TcpRecord(time, UBUNTU_MAC, mac, PROTECTED, KALI_IP,
                                   port, sport, flags, "out"))

    def fired(self, rule):
        return [d for d in self.detections if d.rule == rule]

    def evidence(self):
        return self.rules.evidence(self.tracker.senders[(KALI_IP, KALI_MAC)])


def config_with(section, name, value):
    config = copy.deepcopy(CONFIG)
    config[section][name] = value
    return config


# --- R1 ---

def test_r1_fires_at_the_15th_different_port():
    run = Run()
    for i in range(14):
        run.attempt(1 + i, time=i * 0.01)
    assert run.fired("R1") == []
    [d] = run.attempt(15, time=0.14)
    assert (d.rule, d.attempts, d.text) == ("R1", 15, "R1: 15 different ports in 0.14 seconds")
    assert d.ports == tuple(range(1, 11))


def test_r1_counts_ports_not_tries():
    run = Run()
    for i in range(14):
        run.attempt(1 + i, time=i * 0.01)
    for i in range(20):
        run.attempt(1, time=1 + i * 0.01, sport=50000 + i)    # one port tried 20 more times
    assert run.fired("R1") == []


def test_r1_counts_a_port_tried_before_the_window_again():
    run = Run()
    for i in range(14):
        run.attempt(1 + i, time=i * 0.01)                     # ports 1-14: no fire
    for i in range(14):
        run.attempt(1 + i, time=20 + i * 0.01, sport=41000)   # the same ports, 20 s later
    assert run.fired("R1") == []
    [d] = run.attempt(15, time=20.2, sport=41000)             # 1-14 count again, with 15
    assert d.text == "R1: 15 different ports in 0.2 seconds"


def test_r1_attempts_more_than_a_window_apart_fall_out():
    run = Run()
    for i in range(14):
        run.attempt(1 + i, time=i * 0.1)
    run.attempt(15, time=11.5)
    assert run.fired("R1") == []


def test_r1_does_not_fire_again_while_the_count_crosses_back_and_forth():
    run = Run()
    for i in range(100):                    # one new port every 0.68 s: 14 or 15 in each window
        run.attempt(1 + i, time=i * 0.68)
    assert len(run.fired("R1")) == 1
    assert run.evidence() == ["R1: 100 different ports in 67.3 seconds"]


def test_r1_fires_again_only_after_a_quiet_window():
    run = Run()
    for i in range(20):
        run.attempt(1 + i, time=i * 0.01)
    for i in range(20):                      # 9.9 s quiet: the same burst (like T9's 6.6 s pause)
        run.attempt(101 + i, time=10.09 + i * 0.01)
    assert len(run.fired("R1")) == 1
    for i in range(20):                      # just over 10 s quiet: a new burst
        run.attempt(201 + i, time=20.3 + i * 0.01)
    second = run.fired("R1")[1:]
    assert len(second) == 1
    assert second[0].text == "R1: 15 different ports in 0.14 seconds"
    assert run.evidence() == ["R1: 20 different ports in 0.19 seconds"]


def test_r1_uses_min_ports_from_config():
    run = Run(config=config_with("r1", "min_ports", 3))
    run.attempt(1, time=0)
    run.attempt(2, time=0.1)
    [d] = run.attempt(3, time=0.2)
    assert d.attempts == 3


def test_seconds_text_never_uses_scientific_notation():
    assert rules.seconds_text(0.0139) == "0.0139"
    assert rules.seconds_text(14.4) == "14.4"
    assert rules.seconds_text(99.4) == "99.4"
    assert rules.seconds_text(100) == "100"
    assert rules.seconds_text(105.087) == "105"
    assert rules.seconds_text(999.6) == "1000"      # :.3g alone gave "1e+03"
    assert rules.seconds_text(26000) == "26000"     # :.3g alone gave "2.6e+04"


def test_r1_evidence_for_a_burst_lasting_hours():
    run = Run()
    for i in range(15):
        run.attempt(1 + i, time=i * 0.01)           # fires at the 15th port
    for i in range(3250):                           # then a new port every 8 s: never quiet for a window
        run.attempt(16 + i, time=8 * (i + 1))
    assert len(run.fired("R1")) == 1
    assert run.evidence() == ["R1: 3265 different ports in 26000 seconds"]


# --- R2 ---

def test_r2_fires_once_per_kind():
    run = Run()
    [d] = run.attempt(1, time=0, flags="")
    assert (d.rule, d.attempts, d.text) == ("R2", 1, "R2: 1 NULL probe (no flags) to 1 port")
    assert run.attempt(2, time=0.1, flags="") == []
    assert run.attempt(2, time=0.2, flags="", sport=40001) == []
    assert run.evidence() == ["R2: 3 NULL probes (no flags) to 2 ports"]


def test_r2_uses_each_attempts_own_kind():
    run = Run()
    assert run.attempt(80, time=0, flags="S") == []
    [d] = run.attempt(80, time=1, flags="F", sport=40001)     # same port, first kind was SYN
    assert d.text == "R2: 1 FIN probe (only FIN) to 1 port"
    assert run.attempt(81, time=2, flags="F") == []            # a second FIN: no new detection
    [d] = run.attempt(82, time=3, flags="")                   # a new kind fires again
    assert d.text.startswith("R2: 1 NULL probe")
    [d] = run.attempt(83, time=4, flags="FPU")
    assert d.text == "R2: 1 XMAS probe (FIN+PSH+URG) to 1 port"


# --- R3 ---

def closed_ports(run, ports, start=0.0):
    for i, port in enumerate(ports):
        run.attempt(port, time=start + i)
        run.answer(port, time=start + i + 0.001)


def test_r3_fires_at_the_4th_closed_port():
    run = Run()
    closed_ports(run, [1, 2, 3])
    assert run.fired("R3") == []
    assert run.rules.r3.senders[(KALI_IP, KALI_MAC)].score == 64
    closed_ports(run, [4], start=3)
    [d] = run.fired("R3")
    assert (d.attempts, d.ports, d.text) == (
        4, (1, 2, 3, 4), "R3: 4 closed and 0 open ports, score 256 (scanner at 99)")


def test_r3_open_port_divides():
    run = Run()
    closed_ports(run, [1, 2, 3])
    run.attempt(80, time=3)
    run.answer(80, time=3.001, flags="SA")
    closed_ports(run, [4], start=4)
    assert run.fired("R3") == []
    closed_ports(run, [5], start=5)
    [d] = run.fired("R3")
    assert d.text == "R3: 5 closed and 1 open ports, score 256 (scanner at 99)"


def test_r3_counts_only_the_first_try_at_each_port():
    run = Run()
    for i in range(10):                      # one closed port, tried and answered 10 times
        run.attempt(1, time=i, sport=40000 + i)
        run.answer(1, time=i + 0.001, sport=40000 + i)
    assert run.rules.r3.senders[(KALI_IP, KALI_MAC)].score == 4
    assert run.fired("R3") == []


def test_r3_decision_is_final():
    run = Run()
    closed_ports(run, [1, 2, 3, 4, 5, 6])
    assert len(run.fired("R3")) == 1
    assert run.rules.r3.senders[(KALI_IP, KALI_MAC)].score == 256


def test_r3_normal_sender_is_not_watched_any_more():
    run = Run()
    for i, port in enumerate([21, 22, 80, 8080]):      # 4 open ports: 1/256, below 0.01
        run.attempt(port, time=i)
        run.answer(port, time=i + 0.001, flags="SA")
    assert run.rules.r3.senders[(KALI_IP, KALI_MAC)].decision == "normal"
    closed_ports(run, range(1000, 1010), start=10)
    assert run.fired("R3") == []
    assert run.evidence() == []


# --- HIDE ---

def test_hide_nothing_in_watch_mode():
    run = Run(mode="watch")
    run.attempt(22, time=0)
    assert run.fired("HIDE") == []


@pytest.mark.parametrize("mode", ["hide", "fight"])
def test_hide_fires_once_per_sender(mode):
    run = Run(mode=mode)
    [d] = run.attempt(22, time=0)
    assert (d.rule, d.ports, d.text) == ("HIDE", (22,), "HIDE: port 22 tried 1 time without a knock")
    for i in range(5):                      # SYN retries, or password guessing
        assert run.attempt(22, time=1 + i, sport=41000 + i) == []
    assert len(run.fired("HIDE")) == 1
    assert run.evidence() == ["HIDE: port 22 tried 6 times without a knock"]


def test_hide_not_after_a_knock_and_not_other_ports():
    run = Run(mode="hide", knocked={KALI_IP})
    run.attempt(22, time=0)
    run2 = Run(mode="hide")
    run2.attempt(8080, time=0)
    assert run.fired("HIDE") == run2.fired("HIDE") == []


def test_stand_ins_until_role_b_writes_its_functions(monkeypatch):
    monkeypatch.delattr(modes, "current", raising=False)
    monkeypatch.delattr(knock_checker, "recently_knocked", raising=False)
    assert rules.live_mode() == "watch"
    assert rules.live_recently_knocked(KALI_IP) is False
    monkeypatch.setattr(modes, "current", lambda: "hide", raising=False)
    monkeypatch.setattr(knock_checker, "recently_knocked", lambda ip: ip == WINDOWS_IP, raising=False)
    assert rules.live_mode() == "hide"
    assert rules.live_recently_knocked(WINDOWS_IP) is True
    assert rules.live_recently_knocked(KALI_IP) is False


# --- scan type ---

SYN_22 = ("SYN", "SYN: on open port 22 the sender answered our SYN-ACK with RST (half-open scan)")
CONNECT_22 = ("CONNECT", "CONNECT: on open port 22 the sender completed the connection with ACK, "
              "then closed it without sending data (full-connection scan)")
ONLY_CLOSED = ("UNKNOWN", "UNKNOWN: only closed ports were hit; there our RST ends the attempt "
               "before the sender can react, so a SYN scan and a full-connection scan look the same")
NO_ANSWER = ("UNKNOWN", "UNKNOWN: we answered none of these probes, so the sender's reaction "
             "could not be seen")


def label(run, ip=KALI_IP, mac=KALI_MAC):
    return rules.scan_type([run.tracker.senders[(ip, mac)]])


def visits(run, start, count=5, port=8080):
    """Normal visits: SYN, our SYN-ACK, the sender's ACK, then data (PSH)."""
    for i in range(count):
        time, sport = start + i * 0.1, 50000 + i
        run.attempt(port, time, sport=sport)
        run.answer(port, time + 0.001, flags="SA", sport=sport)
        run.packet(port, time + 0.002, flags="A", sport=sport)
        run.packet(port, time + 0.003, flags="PA", sport=sport)


def scan(run, ports, start, open_ports=(), flags="S", sport=41000):
    """One probe per port, 10 ms apart. A closed port gets our RST. An open port gets
    our SYN-ACK and the scanner's RST for a SYN probe, and nothing for a stealth one."""
    for i, port in enumerate(ports):
        time = start + i * 0.01
        run.attempt(port, time, flags=flags, sport=sport)
        if port not in open_ports:
            run.answer(port, time + 0.001, sport=sport)
        elif flags == "S":
            run.answer(port, time + 0.001, flags="SA", sport=sport)
            run.packet(port, time + 0.002, flags="R", sport=sport)


def test_scan_type_half_open_probe_is_syn():
    run = Run()
    scan(run, [21, 22, 23], start=0, open_ports={22})
    assert label(run) == SYN_22


@pytest.mark.parametrize("close", ["RA", "FA"])
def test_scan_type_connection_closed_before_data_is_connect(close):
    run = Run()
    run.attempt(22, time=0)
    run.answer(22, time=0.001, flags="SA")
    run.packet(22, time=0.002, flags="A")
    run.packet(22, time=0.016, flags=close)
    assert label(run) == CONNECT_22


@pytest.mark.parametrize("flags, expected", [
    ("", ("NULL", "NULL: probes with no flags to 3 ports")),
    ("F", ("FIN", "FIN: probes with only FIN to 3 ports")),
    ("FPU", ("XMAS", "XMAS: probes with FIN+PSH+URG to 3 ports")),
])
def test_scan_type_stealth_probes(flags, expected):
    run = Run()
    scan(run, [21, 22, 23], start=0, open_ports={22}, flags=flags)    # open 22 stays silent
    assert label(run) == expected


def test_scan_type_unknown_only_closed_ports():
    run = Run()
    scan(run, [1, 2, 3], start=0)
    assert label(run) == ONLY_CLOSED


def test_scan_type_unknown_while_the_reaction_is_not_known():
    waiting = ("UNKNOWN", "UNKNOWN: after our SYN-ACK on open port 22 the sender has not yet sent "
               "a RST, a close or data, so a SYN scan and a full-connection scan can't be told apart")
    run = Run()
    run.attempt(22, time=0)
    run.answer(22, time=0.001, flags="SA")
    assert label(run) == waiting
    run.packet(22, time=0.002, flags="A")            # the handshake alone decides nothing
    assert label(run) == waiting


def test_scan_type_unknown_when_our_answers_went_to_another_card():
    run = Run()
    run.attempt(22, time=0)
    run.answer(22, time=0.001, flags="SA", mac=WINDOWS_MAC)
    assert label(run) == ("UNKNOWN", f"UNKNOWN: our SYN-ACK on open port 22 went to a different "
                          f"network card ({WINDOWS_MAC}) from the one that sent the probes, so the "
                          f"scanner's reaction was never seen")


def test_scan_type_unknown_when_we_answered_nothing():
    run = Run()
    run.attempt(22, time=0)
    assert label(run) == NO_ANSWER


def test_scan_type_normal_connections_are_no_scan_evidence():
    run = Run()
    visits(run, start=0)
    assert label(run) == ("UNKNOWN", "UNKNOWN: the sender only made normal connections on open "
                          "port 8080 (it sent data), which are no scan evidence")


def test_scan_type_is_worked_out_again_as_the_scan_goes_on():
    run = Run()
    scan(run, [1, 2, 3, 4], start=0)                 # R3 fires before the scan reaches an open port
    assert [d.rule for d in run.detections] == ["R3"]
    assert label(run) == ONLY_CLOSED
    run.attempt(22, time=1)
    run.answer(22, time=1.001, flags="SA")
    assert label(run)[0] == "UNKNOWN"                # our SYN-ACK is out, no reply yet
    run.packet(22, time=1.002, flags="R")
    assert label(run) == SYN_22


@pytest.mark.parametrize("visits_first", [True, False])
def test_visits_and_a_scan_that_reaches_8080(visits_first):
    """8080 is the only open port the scan reaches (as in Hide mode, where 22 looks closed)."""
    run = Run()
    if visits_first:
        visits(run, start=0)
    scan(run, range(8000, 8101), start=10, open_ports={8080})
    if not visits_first:
        visits(run, start=20)
    assert run.tracker.senders[(KALI_IP, KALI_MAC)].ports[8080].reactions == {"normal", "half-open"}
    assert label(run) == ("SYN", "SYN: on open port 8080 the sender answered our SYN-ACK with RST "
                          "(half-open scan)")


@pytest.mark.parametrize("visits_first", [True, False])
def test_visits_and_a_scan_of_closed_ports_only(visits_first):
    """Hide mode: 22 looks closed and 8080 is outside 1-1000, so the scan reaches no open port."""
    run = Run()
    if visits_first:
        visits(run, start=0)
    scan(run, range(1, 1001), start=10)
    if not visits_first:
        visits(run, start=30)
    assert label(run) == ("UNKNOWN", "UNKNOWN: the sender only made normal connections on open "
                          "port 8080 (it sent data), which are no scan evidence; every other port "
                          "we answered was closed, where a SYN scan and a full-connection scan "
                          "look the same")


def test_stealth_and_syn_probes_from_one_sender():
    run = Run()
    scan(run, range(1, 101), start=0, open_ports={22}, flags="F")
    scan(run, range(1, 1001), start=10, open_ports={22}, sport=42000)
    assert label(run) == ("SYN", "SYN: on open port 22 the sender answered our SYN-ACK with RST "
                          "(half-open scan); also probes with only FIN to 100 ports")


def test_a_tie_in_ports_goes_to_the_stealth_kind():
    run = Run()
    scan(run, range(1, 21), start=0, open_ports={22}, flags="F")
    scan(run, range(1, 21), start=10, open_ports={22}, sport=42000)
    assert label(run) == ("FIN", "FIN: probes with only FIN to 20 ports; also SYN probes to 20 ports")


def test_one_odd_stealth_probe_does_not_relabel_a_syn_scan():
    """nmap -O adds a NULL probe to an open port and an Xmas probe to a closed one."""
    run = Run()
    scan(run, range(1, 1001), start=0, open_ports={22})
    run.attempt(22, time=20, flags="", sport=43000)
    run.attempt(1, time=20.1, flags="FPU", sport=43001)
    assert label(run) == ("SYN", "SYN: on open port 22 the sender answered our SYN-ACK with RST "
                          "(half-open scan); also probes with no flags to 1 port, "
                          "probes with FIN+PSH+URG to 1 port")
    assert len(run.fired("R2")) == 2                 # the rules still report both


def test_half_open_wins_over_full_connection():
    run = Run()
    scan(run, [22], start=0, open_ports={22})
    run.attempt(8080, time=1, sport=44000)
    run.answer(8080, time=1.001, flags="SA", sport=44000)
    run.packet(8080, time=1.002, flags="A", sport=44000)
    run.packet(8080, time=1.016, flags="RA", sport=44000)
    assert label(run) == ("SYN", "SYN: on open port 22 the sender answered our SYN-ACK with RST "
                          "(half-open scan); on port 8080 it also completed a connection and "
                          "closed it without sending data")


def test_scan_type_of_several_senders():
    """A6 will pass every sender behind one card. Decoys get no answers, so they change nothing."""
    run = Run()
    for decoy in ["10.1.2.3", "10.4.5.6"]:
        run.attempt(22, time=0, ip=decoy)
    scan(run, [22], start=0.1, open_ports={22})
    decoys = [run.tracker.senders[(ip, KALI_MAC)] for ip in ["10.1.2.3", "10.4.5.6"]]
    kali = run.tracker.senders[(KALI_IP, KALI_MAC)]
    assert rules.scan_type(decoys) == NO_ANSWER
    assert rules.scan_type(decoys + [kali]) == SYN_22


# --- the recordings ---

@cache
def detect(name, mode="watch"):
    """Same as rules.detect, but on the cached records of tests/lab.py. Also returns
    the scan type of each detection's sender at the moment the rule fired."""
    tracker = Tracker()
    rules_ = Rules(CONFIG, current_mode=lambda: mode, recently_knocked=lambda ip: False)
    detections, labels = [], []
    for record in recording(name):
        event = tracker.update(record)
        if event is not None:
            found = rules_.check(event)
            detections.extend(found)
            labels.extend(rules.scan_type([d.sender]) for d in found)
    return tracker, rules_, detections, labels


def summary(name, mode="watch"):
    """(rule, claimed address, attempts) of each detection, in the order they fired."""
    return [(d.rule, d.sender.ip, d.attempts) for d in detect(name, mode)[2]]


def evidence(name, ip=KALI_IP, mac=KALI_MAC, mode="watch"):
    tracker, rules_ = detect(name, mode)[:2]
    return rules_.evidence(tracker.senders[(ip, mac)])


def test_normal_traffic_gives_nothing():
    assert summary("t1_web.pcap") == []
    assert summary("t2_ssh.pcap") == []


def test_t3_fast_syn_scan():
    assert summary("t3_syn.pcap") == [("R3", KALI_IP, 5), ("R1", KALI_IP, 15)]
    r1 = detect("t3_syn.pcap")[2][1]
    assert r1.seconds == pytest.approx(0.014, abs=0.001)
    assert evidence("t3_syn.pcap")[0] == "R1: 1000 different ports in 1.4 seconds"


def test_t4_fast_connect_scan():
    assert summary("t4_connect.pcap") == [("R3", KALI_IP, 4), ("R1", KALI_IP, 15)]


def test_t5_stealth_scans():
    for name, kind, r3_at in [("t5_null.pcap", "NULL", 5), ("t5_fin.pcap", "FIN", 6),
                              ("t5_xmas.pcap", "XMAS", 5)]:
        assert summary(name) == [("R2", KALI_IP, 1), ("R3", KALI_IP, r3_at), ("R1", KALI_IP, 15)], name
        assert detect(name)[2][0].text.startswith(f"R2: 1 {kind} probe"), name
        assert f"R2: 1001 {kind} probes" in evidence(name)[1], name


def test_t6_slow_scan_only_r3_at_probe_8():
    [d] = detect("t6_slow.pcap")[2]
    assert (d.rule, d.attempts, d.ports[-1]) == ("R3", 8, 28)
    assert d.seconds == pytest.approx(105.1, abs=0.1)
    assert d.text == "R3: 6 closed and 2 open ports, score 256 (scanner at 99)"


def test_t7_one_r1_per_claimed_address_r3_only_for_kali():
    detections = detect("t7_decoy.pcap")[2]
    r1 = [d for d in detections if d.rule == "R1"]
    assert len(r1) == 11 and {d.sender.mac for d in r1} == {KALI_MAC}
    assert [(d.rule, d.sender.ip, d.attempts) for d in detections if d.rule != "R1"] == [("R3", KALI_IP, 4)]


def test_t8_spoofed_sender_is_the_pair_with_kalis_mac():
    assert summary("t8_spoof.pcap") == [("R3", WINDOWS_IP, 4), ("R1", WINDOWS_IP, 15)]
    assert {d.sender.mac for d in detect("t8_spoof.pcap")[2]} == {KALI_MAC}
    assert evidence("t8_spoof.pcap", WINDOWS_IP)[0] == "R1: 30 different ports in 0.125 seconds"


def test_t9_four_runs_one_r1():
    assert summary("t9_repeat.pcap") == [("R3", KALI_IP, 4), ("R1", KALI_IP, 15)]
    assert evidence("t9_repeat.pcap")[0] == "R1: 1000 different ports in 14.4 seconds"


def test_hide_mode_replay():
    assert [d for d in summary("t2_ssh.pcap", "hide") if d[0] == "HIDE"] == [("HIDE", WINDOWS_IP, 1)]
    assert [d for d in summary("t9_repeat.pcap", "hide") if d[0] == "HIDE"] == [("HIDE", KALI_IP, 17)]
    assert evidence("t9_repeat.pcap", mode="hide")[-1] == "HIDE: port 22 tried 4 times without a knock"
    assert len([d for d in detect("t7_decoy.pcap", "hide")[2] if d.rule == "HIDE"]) == 11
    # Fight back includes Hide: in T6, port 22 is the 5th probe
    assert summary("t6_slow.pcap", "fight") == [("HIDE", KALI_IP, 5), ("R3", KALI_IP, 8)]


# --- scan type on the recordings ---

KALI = (KALI_IP, KALI_MAC)
SPOOFED = (WINDOWS_IP, KALI_MAC)          # T8: Windows' address, sent from Kali's card


@pytest.mark.parametrize("name, sender, expected", [
    # T1 and T2: no rule fires, so no incident ever shows these
    ("t1_web.pcap", KALI, ("UNKNOWN", "UNKNOWN: the sender only made normal connections on open "
                           "port 8080 (it sent data), which are no scan evidence")),
    ("t2_ssh.pcap", (WINDOWS_IP, WINDOWS_MAC), ("UNKNOWN", "UNKNOWN: the sender only made normal "
                    "connections on open port 22 (it sent data), which are no scan evidence")),
    ("t3_syn.pcap", KALI, SYN_22),
    ("t4_connect.pcap", KALI, CONNECT_22),
    ("t5_null.pcap", KALI, ("NULL", "NULL: probes with no flags to 1000 ports")),
    ("t5_fin.pcap", KALI, ("FIN", "FIN: probes with only FIN to 1000 ports")),
    ("t5_xmas.pcap", KALI, ("XMAS", "XMAS: probes with FIN+PSH+URG to 1000 ports")),
    ("t6_slow.pcap", KALI, ("SYN", "SYN: on open ports 22, 8080 the sender answered our SYN-ACK "
                            "with RST (half-open scan)")),
    ("t7_decoy.pcap", KALI, SYN_22),
    ("t8_spoof.pcap", SPOOFED, ("UNKNOWN", f"UNKNOWN: our SYN-ACK on open port 22 went to a "
                                f"different network card ({WINDOWS_MAC}) from the one that sent "
                                f"the probes, so the scanner's reaction was never seen")),
    ("t9_repeat.pcap", KALI, SYN_22),
])
def test_scan_type_of_each_recording(name, sender, expected):
    tracker = detect(name)[0]
    assert rules.scan_type([tracker.senders[sender]]) == expected


def test_t7_decoys_alone_are_unknown_and_the_whole_card_is_syn():
    tracker = detect("t7_decoy.pcap")[0]
    decoys = [s for (ip, _), s in tracker.senders.items() if ip != KALI_IP]
    assert len(decoys) == 10
    assert {rules.scan_type([s]) for s in decoys} == {NO_ANSWER}      # we answered none of them
    assert rules.scan_type(list(tracker.senders.values())) == SYN_22


def labels_when_rules_fired(name):
    """(rule, attempts, label) at the moment each rule fired."""
    _, _, detections, labels = detect(name)
    return [(d.rule, d.attempts, kind) for d, (kind, _) in zip(detections, labels)]


def test_scan_type_is_worked_out_again_on_the_recordings():
    # T3: R3 fires before the scan reaches port 22 (its 10th attempt), R1 after it
    assert labels_when_rules_fired("t3_syn.pcap") == [("R3", 5, "UNKNOWN"), ("R1", 15, "SYN")]
    # T4 and T9: both rules fire before port 22, so the final label comes after them
    assert labels_when_rules_fired("t4_connect.pcap") == [("R3", 4, "UNKNOWN"), ("R1", 15, "UNKNOWN")]
    assert labels_when_rules_fired("t9_repeat.pcap") == [("R3", 4, "UNKNOWN"), ("R1", 15, "UNKNOWN")]
    # T8: only closed ports when the rules fire; the reason changes at port 22 (attempt 22)
    assert labels_when_rules_fired("t8_spoof.pcap") == [("R3", 4, "UNKNOWN"), ("R1", 15, "UNKNOWN")]
    assert detect("t8_spoof.pcap")[3][-1] == ONLY_CLOSED
