"""Tests for alerts.py and main.py: the recordings (see recordings/README.md), then hand-made records."""
from functools import cache

import pytest

import alerts
import capture
import main
from alerts import Alerts, Detector, incident_id, severity, strong
from capture import ArpRecord, TcpRecord
from lab import (CONFIG, KALI_IP, KALI_MAC, PROTECTED, T7_DECOYS, UBUNTU_MAC, WINDOWS_IP,
                 WINDOWS_MAC, recording)

UPDATE = CONFIG["alerts"]["update_seconds"]
R1_R3, R1_R2_R3 = ["R1", "R3"], ["R1", "R2", "R3"]


class Rebuilder(Alerts):
    """Builds every incident after every record: slow, but obviously right."""

    def _changes(self, event, detections, new_fact):
        super()._changes(event, detections, new_fact)      # starts incidents, notes which rules fired
        return list(self.cards.values())


def run(records, mode="watch", alerts_class=Alerts):
    """Feeds the records to a new Detector. Each publish gives (the card's attempts so far,
    the number of records read so far, the incident)."""
    published, read = [], [0]

    def keep(incident):
        attempts = sum(n for (_, mac), n in detector.rules.attempts.items() if mac == incident.attacker_mac)
        published.append((attempts, read[0], incident))

    detector = Detector(CONFIG, lambda: mode, lambda ip: False, publish=keep)
    detector.alerts = alerts_class(CONFIG, detector.tracker, detector.rules, detector.facts, keep)
    for record in records:
        read[0] += 1
        detector.handle(record)
    detector.finish()
    return published


@cache
def replayed(name, mode="watch"):
    return tuple(run(recording(name), mode))


def sequence(name, mode="watch"):
    """(attempts, rules, scan type, severity, confirmed) at each publish."""
    return [(n, i.rules, i.scan_type, i.severity, i.confirmed) for n, _, i in replayed(name, mode)]


def final(name, mode="watch"):
    return replayed(name, mode)[-1][2]


def without_kalis_arp(name):
    return [r for r in recording(name) if not (isinstance(r, ArpRecord) and r.sender_mac == KALI_MAC)]


# --- the recordings, Watch mode ---

def test_normal_traffic_gives_no_incident():
    assert replayed("t1_web.pcap") == replayed("t2_ssh.pcap") == ()


SEQUENCES = {      # (the card's attempts, rules, scan type) at each publish
    "t3_syn.pcap": [(5, ["R3"], "UNKNOWN"), (10, ["R3"], "SYN"), (15, R1_R3, "SYN"), (1000, R1_R3, "SYN")],
    "t4_connect.pcap": [(4, ["R3"], "UNKNOWN"), (15, R1_R3, "UNKNOWN"), (28, R1_R3, "CONNECT"),
                        (1000, R1_R3, "CONNECT")],
    "t6_slow.pcap": [(n, ["R3"], "SYN") for n in range(8, 25)],    # then one update per probe, 15 s apart
    "t7_decoy.pcap": [(35, ["R3"], "UNKNOWN"), (135, ["R3"], "SYN"), (155, R1_R3, "SYN"),
                      (11000, R1_R3, "SYN")],
    "t8_spoof.pcap": [(4, ["R3"], "UNKNOWN"), (15, R1_R3, "UNKNOWN"), (30, R1_R3, "UNKNOWN")],
    "t9_repeat.pcap": [(4, ["R3"], "UNKNOWN"), (15, R1_R3, "UNKNOWN"), (18, R1_R3, "SYN"),
                       (2026, R1_R3, "SYN"), (4000, R1_R3, "SYN")],
}


@pytest.mark.parametrize("name", SEQUENCES)
def test_what_is_published_and_when(name):
    assert [(n, rules, label) for n, rules, label, _, _ in sequence(name)] == SEQUENCES[name]
    assert {(s, c) for *_, s, c in sequence(name)} == {("high", True)}    # R3 fires first


@pytest.mark.parametrize("name, label, r3_at", [("t5_null.pcap", "NULL", 5), ("t5_fin.pcap", "FIN", 6),
                                                ("t5_xmas.pcap", "XMAS", 5)])
def test_stealth_scans_are_confirmed_once_r3_fires(name, label, r3_at):
    assert sequence(name) == [(1, ["R2"], label, "medium", False),     # R2 alone, at the first probe
                              (r3_at, ["R2", "R3"], label, "high", True),
                              (15, R1_R2_R3, label, "high", True),
                              (1001, R1_R2_R3, label, "high", True)]   # the end: port 22 tried twice


@pytest.mark.parametrize("name, decoys, spoofed, ports", [
    ("t3_syn.pcap", [], False, 1000), ("t4_connect.pcap", [], False, 1000),
    ("t5_null.pcap", [], False, 1000), ("t5_fin.pcap", [], False, 1000), ("t5_xmas.pcap", [], False, 1000),
    ("t6_slow.pcap", [], False, 22), ("t7_decoy.pcap", list(T7_DECOYS), False, 1000),
    ("t8_spoof.pcap", [WINDOWS_IP], True, 30), ("t9_repeat.pcap", [], False, 1000)])
def test_one_incident_per_scan_recording(name, decoys, spoofed, ports):
    published = replayed(name)
    incident = published[-1][2]
    assert {i.id for _, _, i in published} == {incident.id}          # T7's 11 addresses, T9's 4 runs
    assert (incident.attacker_ip, incident.attacker_mac, incident.target_ip) == (KALI_IP, KALI_MAC, PROTECTED)
    assert (incident.decoy_ips, incident.spoofed, incident.ports_tried) == (decoys, spoofed, ports)
    assert incident.action is None                                    # Role B's field


def test_times_and_sample_ports():
    t3, t6, t8 = final("t3_syn.pcap"), final("t6_slow.pcap"), final("t8_spoof.pcap")
    assert t3.last_seen - t3.first_seen == pytest.approx(1.40, abs=0.01)     # 1000 SYNs in 1.4 s
    assert t6.last_seen - t6.first_seen == pytest.approx(345.3, abs=0.1)     # 24 SYNs, 15 s apart
    assert t3.sample_ports == [21, 25, 995, 80, 23, 111, 199, 22, 113, 143]  # in nmap's order
    assert t8.sample_ports == list(range(1, 11))                              # in Scapy's order


def test_t3_explanation():
    assert final("t3_syn.pcap").explanation == (
        "possible scan: R1: 1000 different ports in 1.4 seconds; R3: 4 closed and 0 open ports, "
        "score 256 (scanner at 99); scan type SYN: on open port 22 the sender answered our SYN-ACK "
        "with RST (half-open scan); real attacker 192.168.56.20: the probes came from card "
        "08:00:27:f6:ba:fa, which is 192.168.56.20 (ARP, our packets)")


def test_t7_explanation_has_one_r1_line_for_eleven_addresses():
    assert final("t7_decoy.pcap").explanation == (
        "possible scan: R1: 1000 different ports in 8.82 seconds (fired for 11 addresses); R3: 4 closed "
        "and 0 open ports, score 256 (scanner at 99); scan type SYN: on open port 22 the sender answered "
        "our SYN-ACK with RST (half-open scan); real attacker 192.168.56.20, hiding behind 10 decoys: "
        "all 11 addresses came from card 08:00:27:f6:ba:fa, which is 192.168.56.20 (ARP, our packets)")


def test_t8_explanation():
    assert final("t8_spoof.pcap").explanation == (
        "possible scan: R1: 30 different ports in 0.125 seconds; R3: 4 closed and 0 open ports, score 256 "
        "(scanner at 99); scan type UNKNOWN: our SYN-ACK on open port 22 went to a different network card "
        "(0a:00:27:00:00:02) from the one that sent the probes, so the scanner's reaction was never seen; "
        "real attacker 192.168.56.20, hiding behind 1 decoy: the probes came from card 08:00:27:f6:ba:fa, "
        "which is 192.168.56.20 (ARP); spoofed: 192.168.56.1 belongs to card 0a:00:27:00:00:02 "
        "(ARP, our packets)")


def test_the_first_publish_says_what_was_known_then():
    """T3's incident starts with R3, before the scan reaches port 22."""
    assert replayed("t3_syn.pcap")[0][2].explanation.startswith(
        "possible scan: R3: 4 closed and 0 open ports, score 256 (scanner at 99); "
        "scan type UNKNOWN: only closed ports were hit")


# --- the recordings, Hide and Fight back (the recordings hold no knocks) ---

def test_t2_in_hide_mode_the_admins_login_fires_hide_alone():
    published = replayed("t2_ssh.pcap", "hide")
    assert {(i.attacker_ip, i.attacker_mac, tuple(i.rules), i.severity, i.confirmed)
            for _, _, i in published} == {(WINDOWS_IP, WINDOWS_MAC, ("HIDE",), "low", False)}


def test_t6_in_fight_mode_hide_alone_is_not_confirmed_r3_is():
    seq = sequence("t6_slow.pcap", "fight")
    assert seq[0] == (5, ["HIDE"], "SYN", "low", False)                  # port 22 is the 5th probe
    assert all(s[1:] == (["HIDE"], "SYN", "low", False) for s in seq if s[0] < 8)
    assert next(s for s in seq if s[4]) == (8, ["R3", "HIDE"], "SYN", "high", True)


def test_t7_in_hide_mode_one_incident_and_one_hide_line():
    published = replayed("t7_decoy.pcap", "hide")
    assert len({i.id for _, _, i in published}) == 1
    assert published[-1][2].rules == ["R1", "R3", "HIDE"]
    assert ("; HIDE: port 22 tried 1 time without a knock (fired for 11 addresses); "
            in published[-1][2].explanation)


# --- severity and confirmed ---

@pytest.mark.parametrize("rules, expected", [
    (["HIDE"], ("low", False)), (["R1"], ("medium", False)), (["R2"], ("medium", False)),
    (["R2", "HIDE"], ("medium", False)), (["R3"], ("high", True)), (["R1", "R2"], ("high", True)),
    (["R1", "HIDE"], ("high", True)), (["R1", "R2", "R3", "HIDE"], ("high", True))])
def test_severity_and_strong_evidence(rules, expected):
    assert (severity(rules), strong(rules)) == expected


ARP_KALI = ArpRecord(0.0, "request", KALI_MAC, KALI_IP, PROTECTED)


def probe(port, time, flags="S", ip=KALI_IP):
    """An attempt from Kali's card, claiming address ip."""
    return TcpRecord(time, KALI_MAC, UBUNTU_MAC, ip, PROTECTED, 40000 + port, port, flags, "in")


def answer(port, time, flags="RA", ip=KALI_IP):
    """Our answer to probe(port): "RA" means closed, "SA" open."""
    return TcpRecord(time, UBUNTU_MAC, KALI_MAC, PROTECTED, ip, port, 40000 + port, flags, "out")


def closed(ports, start=0.0, step=0.25):
    """Probes to closed ports, each answered with our RST an eighth of a second later.
    Quarters and eighths are exact in binary, so the time comparisons are exact."""
    return [r for i, port in enumerate(ports)
            for r in (probe(port, start + i * step), answer(port, start + i * step + 0.125))]


def opened(ports, start=1.0):
    """Probes to open ports, 1 ms apart, each answered with our SYN-ACK."""
    return [r for i, port in enumerate(ports)
            for r in (probe(port, start + i * 0.001), answer(port, start + i * 0.001 + 0.0005, "SA"))]


def quiet(time):
    """A packet that changes nothing (an ACK in the operator's SSH session): only time passes."""
    return TcpRecord(time, WINDOWS_MAC, UBUNTU_MAC, WINDOWS_IP, PROTECTED, 64083, 22, "A", "in")


def last(records, mode="watch"):
    return run(records, mode)[-1][2]


@pytest.mark.parametrize("records, mode, expected", [
    ([ARP_KALI, *opened(range(1000, 1015))], "watch", (["R1"], "medium", False)),   # R3 decides "normal"
    ([ARP_KALI, probe(22, 1.0, "FPU")], "hide", (["R2", "HIDE"], "medium", False)),  # one packet, two rules
    ([ARP_KALI, probe(22, 1.0), answer(22, 1.125)], "hide", (["HIDE"], "low", False)),
    ([ARP_KALI, *closed([1, 2, 3, 4], step=15.0)], "watch", (["R3"], "high", True)),  # a slow scan
    ([ARP_KALI, *opened(range(1000, 1014)), probe(2000, 2.0, "")], "watch", (["R1", "R2"], "high", True)),
])
def test_which_evidence_confirms(records, mode, expected):
    incident = last(records, mode)
    assert (incident.rules, incident.severity, incident.confirmed) == expected


def test_strong_evidence_without_a_named_attacker_is_never_confirmed():
    published = run(without_kalis_arp("t8_spoof.pcap"))
    assert {(i.attacker_ip, i.severity, i.confirmed) for _, _, i in published} == {("unknown", "high", False)}
    assert published[-1][2].decoy_ips == [WINDOWS_IP]                 # and Windows is still not blamed


def test_probes_claiming_only_an_outside_address():
    incident = last([ARP_KALI] + [probe(port, port * 0.01, ip="8.8.8.8") for port in range(1, 20)])
    assert (incident.attacker_ip, incident.rules, incident.severity, incident.confirmed) == (
        "unknown", ["R1"], "medium", False)


# --- when publish runs ---

def test_counts_are_held_back_for_update_seconds():
    records = [ARP_KALI, *closed([1, 2, 3, 4])]           # R3 fires at the 4th answer: record 9, 0.875 s
    records += closed(range(5, 10), start=1.0)             # 5 more ports: only the counts grow
    records += [quiet(0.875 + UPDATE - 0.125), quiet(0.875 + UPDATE)]
    assert [(read, i.ports_tried) for _, read, i in run(records)] == [(9, 4), (21, 9)]


def test_the_end_of_the_run_publishes_what_is_held_back():
    records = [ARP_KALI, *closed([1, 2, 3, 4]), *closed(range(5, 10), start=1.0)]
    assert [(read, i.ports_tried) for _, read, i in run(records)] == [(9, 4), (19, 9)]


def test_nothing_is_published_when_nothing_changed():
    records = [ARP_KALI, *closed([1, 2, 3, 4]), quiet(30.0), quiet(60.0)]
    assert [read for _, read, _ in run(records)] == [9]


def test_a_new_decoy_is_published_at_once():
    records = [ARP_KALI, *closed([1, 2, 3, 4]), probe(5, 1.0, ip="10.9.9.9")]
    assert [(read, i.decoy_ips) for _, read, i in run(records)] == [(9, []), (10, ["10.9.9.9"])]


def test_a_late_arp_names_the_attacker_at_once():
    records = without_kalis_arp("t8_spoof.pcap")
    records.append(ArpRecord(records[-1].time + 0.5, "request", KALI_MAC, KALI_IP, PROTECTED))
    *_, before, after = run(records)
    assert (before[2].attacker_ip, before[2].confirmed) == ("unknown", False)
    assert (after[1], after[2].attacker_ip, after[2].confirmed) == (len(records), KALI_IP, True)


def test_confirmed_goes_back_to_false_when_the_attacker_becomes_contested():
    records = list(recording("t3_syn.pcap"))
    records.append(ArpRecord(records[-1].time + 0.5, "reply", KALI_MAC, WINDOWS_IP, PROTECTED))  # forged
    *_, before, after = run(records)
    assert (before[2].attacker_ip, before[2].confirmed) == (KALI_IP, True)
    assert (after[1], after[2].attacker_ip, after[2].confirmed, after[2].severity) == (
        len(records), "unknown", False, "high")
    assert after[2].id == before[2].id


@pytest.mark.parametrize("name, mode", [("t2_ssh.pcap", "hide"), ("t3_syn.pcap", "watch"),
                                        ("t6_slow.pcap", "fight"), ("t8_spoof.pcap", "watch")])
def test_building_only_on_changes_publishes_what_building_after_every_record_does(name, mode):
    assert run(recording(name), mode) == run(recording(name), mode, Rebuilder)


def test_two_replays_give_the_same_incidents_and_ids():
    assert run(recording("t7_decoy.pcap")) == run(recording("t7_decoy.pcap"))


def test_incident_ids():
    first = incident_id(KALI_MAC, 1795000000.123456)
    assert first == incident_id(KALI_MAC, 1795000000.123456)              # same card and start
    assert first != incident_id(KALI_MAC, 1795000000.123457)              # another start
    assert first != incident_id(WINDOWS_MAC, 1795000000.123456)           # another card
    assert len(first) == 32 and set(first) <= set("0123456789abcdef")     # like uuid4().hex


def test_role_b_gets_a_copy_it_may_change():
    received = []
    detector = Detector(CONFIG, lambda: "watch", lambda ip: False, publish=received.append)
    for record in [ARP_KALI, *closed([1, 2, 3, 4])]:
        detector.handle(record)
    kept = detector.alerts.cards[KALI_MAC].published
    assert received == [kept] and received[0] is not kept
    received[0].action = "blocked until 19:45"            # as Role B's responder may do
    assert kept.action is None


# --- main.py ---

@pytest.fixture(autouse=True)
def no_role_b_in_live(monkeypatch):
    """live() also starts Role B (firewall, database), which needs root and the
    real database: these tests check Role A's chain only, so Role B is skipped."""
    monkeypatch.setattr(main, "start_defense", lambda config: None)
    monkeypatch.setattr(main, "defend", lambda incident: None)
    monkeypatch.setattr(main, "report_detector", lambda ok, message: None)


def test_main_replay_prints_every_publish(capsys):
    main.main(["--replay", "recordings/t8_spoof.pcap"])
    lines = capsys.readouterr().out.splitlines()
    heads = [line for line in lines if line.startswith("incident ")]
    assert len(heads) == 3 and len(lines) == 6                         # two lines per publish
    assert heads[0].startswith(f"incident {final('t8_spoof.pcap').id[:8]}: 192.168.56.20 "
                               "(08:00:27:f6:ba:fa) high, confirmed, UNKNOWN, rules R3, 4 ports, "
                               "1 decoy, spoofed, last seen ")
    assert lines[-1] == "  " + final("t8_spoof.pcap").explanation


def test_main_replay_in_another_mode(capsys):
    main.main(["--replay", "recordings/t2_ssh.pcap", "--mode", "hide"])
    assert "rules HIDE" in capsys.readouterr().out


def test_mode_works_only_with_replay():
    with pytest.raises(SystemExit):
        main.main(["--mode", "hide"])


def test_live_runs_the_chain_and_finishes_at_ctrl_c(monkeypatch):
    published = []
    monkeypatch.setattr(alerts, "publish", published.append)

    def fake_run_live(handle_record, interface, protected_ip, knock_port, on_knock, report):
        assert (interface, protected_ip, knock_port, on_knock) == (
            CONFIG["interface"], PROTECTED, CONFIG["knock"]["udp_port"], capture.send_knock)
        for record in recording("t3_syn.pcap"):
            handle_record(record)                  # then return, as run_live does at Ctrl+C

    monkeypatch.setattr(capture, "run_live", fake_run_live)
    main.main([])
    assert [i.ports_tried for i in published] == [5, 10, 15, 1000]    # the last one comes from finish()


def test_live_prints_how_late_each_incident_was_shown(monkeypatch, capsys):
    records = [ARP_KALI, *closed([1, 2, 3, 4])]           # R3 fires at the 4th answer: packet time 0.875
    records += closed(range(5, 10), start=1.0)             # only counts grow: held back to the end of the run

    def fake_run_live(handle_record, *args, **kwargs):
        for record in records:
            handle_record(record)

    monkeypatch.setattr(capture, "run_live", fake_run_live)
    main.live(CONFIG, clock=lambda: 1.125)
    lines = capsys.readouterr().out.splitlines()
    assert [line.startswith("incident ") for line in lines] == [True, False, False] * 2
    assert lines[2::3] == ["  shown 0.25 s after the packet that triggered it",
                           "  shown at the end of the run (Ctrl+C), not after a packet"]


def test_live_without_root_says_so(monkeypatch):
    def no_root(*args, **kwargs):
        raise PermissionError

    monkeypatch.setattr(capture, "run_live", no_root)
    with pytest.raises(SystemExit, match="Live capture needs root"):
        main.main([])