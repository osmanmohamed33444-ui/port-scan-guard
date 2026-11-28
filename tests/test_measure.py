"""Tests for tools/measure.py (A8): the numbers on the recordings, the checks, the R1 sweep, the doc.

The module is imported as tool, not by its names: pytest would take its class
Test for a test class."""
import copy
from functools import cache

import pytest

from lab import CONFIG, KALI_IP, KALI_MAC, WINDOWS_IP, recording
from tools import measure as tool

TESTS = {t.file: t for t in tool.TESTS}


@cache
def measured(file):
    return tool.measure_file(TESTS[file], recording(file), CONFIG)


def probes(moment):
    return None if moment is None else moment.probes


# --- the recordings ---

@pytest.mark.parametrize("file", TESTS)
def test_every_recording_gives_its_expected_result(file):
    assert measured(file).differs == []


def test_normal_traffic_gives_no_incident_and_stays_far_from_the_limits():
    for file in ("t1_web.pcap", "t2_ssh.pcap"):
        assert (measured(file).incidents, measured(file).false_alarms) == (0, [])
        assert tool.margins(recording(file), CONFIG) == (1, 0.25)       # R1 fires at 15 ports, R3 at 99


@pytest.mark.parametrize("file, r1, r2, r3", [         # the probe after which each rule first fired
    ("t3_syn.pcap", 15, None, 5), ("t4_connect.pcap", 15, None, 4),
    ("t5_null.pcap", 15, 1, 5), ("t5_fin.pcap", 15, 1, 6), ("t5_xmas.pcap", 15, 1, 5),
    ("t6_slow.pcap", None, None, 8), ("t7_decoy.pcap", 155, None, 35),
    ("t8_spoof.pcap", 15, None, 4), ("t9_repeat.pcap", 15, None, 4)])
def test_when_each_rule_fired(file, r1, r2, r3):
    assert [probes(measured(file).fired.get(rule)) for rule in ("R1", "R2", "R3")] == [r1, r2, r3]


def test_detection_speed():
    t3 = measured("t3_syn.pcap")
    assert t3.confirmed == t3.first_alert
    assert (t3.first_alert.probes, t3.first_alert.rules) == (5, ("R3",))
    assert t3.first_alert.seconds == pytest.approx(0.00299, abs=1e-5)
    t5 = measured("t5_fin.pcap")                       # R2 alone is not confirmed; R3 confirms it
    assert (t5.first_alert.probes, t5.first_alert.rules, t5.first_alert.severity) == (1, ("R2",), "medium")
    assert (t5.confirmed.probes, t5.confirmed.rules) == (6, ("R2", "R3"))
    t6 = measured("t6_slow.pcap")
    assert (t6.confirmed.probes, round(t6.confirmed.seconds, 1)) == (8, 105.1)
    t7 = measured("t7_decoy.pcap")                     # each port is probed from 11 addresses
    assert (t7.first_alert.probes, t7.first_alert.ports, t7.addresses["R1"], t7.probes) == (35, 4, 11, 11000)


def test_scan_type_as_it_was_published():
    def labels(file):
        return [(label, when.probes) for label, when in measured(file).labels]

    assert labels("t4_connect.pcap") == [("UNKNOWN", 4), ("CONNECT", 28)]
    assert labels("t7_decoy.pcap") == [("UNKNOWN", 35), ("SYN", 135)]
    assert labels("t8_spoof.pcap") == [("UNKNOWN", 4)]


def test_unmasking_and_nobody_innocent_blamed():
    t7, t8 = measured("t7_decoy.pcap"), measured("t8_spoof.pcap")
    assert (t7.named, t7.blamed, len(t7.claimed), len(t7.final.decoy_ips)) == ([KALI_IP], [], 11, 10)
    assert (t8.named, t8.blamed, t8.claimed, t8.final.decoy_ips, t8.final.spoofed) == (
        [KALI_IP], [], [WINDOWS_IP], [WINDOWS_IP], True)


def test_the_blame_check_can_fail():
    """Measured as if Windows had really sent T8's probes, naming Kali is blaming an innocent."""
    m = tool.measure_file(TESTS["t8_spoof.pcap"], recording("t8_spoof.pcap"), CONFIG,
                          attacker=(WINDOWS_IP, KALI_MAC))
    assert m.blamed == [KALI_IP]
    assert f"BLAMED {KALI_IP}" in m.differs and f"attacker {KALI_IP}" in m.differs


def test_a_false_alarm_is_reported():
    config = copy.deepcopy(CONFIG)
    config["r1"]["min_ports"] = 1                      # every new connection is an R1 alert
    m = tool.measure_file(TESTS["t1_web.pcap"], recording("t1_web.pcap"), config)
    assert m.differs == [f"false alarm: an incident for card {KALI_MAC}", f"BLAMED {KALI_IP}"]


def test_slow_scan_probe_by_probe():
    slow = tool.timeline(recording("t6_slow.pcap"), CONFIG)
    assert len(slow) == 24 and {p.r1 for p in slow} == {1}             # never more than 1 port in 10 s
    assert [round(p.seconds) for p in slow[:3]] == [0, 15, 30]
    assert [p.answer for p in slow[:8]] == ["closed"] * 3 + ["open"] * 2 + ["closed"] * 3   # 8080, then 22
    assert [p.score for p in slow[:8]] == [4, 16, 64, 16, 4, 16, 64, 256]
    assert [p.decision for p in slow[:8]] == [None] * 7 + ["scanner"]
    assert [p.n for p in slow if p.repeat] == [11, 22]                 # port 21 again


# --- the R1 sweep ---

def test_r1_sweep_changes_only_copies_of_the_config():
    before = copy.deepcopy(CONFIG)
    files = ("t1_web.pcap", "t6_slow.pcap", "t8_spoof.pcap")
    settings = tool.sweep({f: recording(f) for f in files}, CONFIG,
                          min_ports=(1, 30, 31), window_seconds=(210, 211))
    assert CONFIG == before
    assert [(s.key, s.value) for s in settings] == [          # today's values are added: 15 and 10
        ("min_ports", 1), ("min_ports", 15), ("min_ports", 30), ("min_ports", 31),
        ("window_seconds", 10), ("window_seconds", 210), ("window_seconds", 211)]
    r1 = [(probes(s.results["t6_slow.pcap"].fired.get("R1")), probes(s.results["t8_spoof.pcap"].fired.get("R1")))
          for s in settings]
    assert r1 == [(1, 1), (None, 15), (None, 30), (None, None), (None, 15), (None, 15), (16, 15)]
    assert [s.results["t1_web.pcap"].incidents for s in settings] == [1, 0, 0, 0, 0, 0, 0]
    assert settings[-1].results["t6_slow.pcap"].fired["R1"].seconds == pytest.approx(225.2, abs=0.1)


# --- the doc ---

def small_report():
    runs = [(TESTS[f], {"replay": measured(f)}) for f in ("t2_ssh.pcap", "t6_slow.pcap", "t8_spoof.pcap")]
    margins = {("t2_ssh.pcap", "replay"): tool.margins(recording("t2_ssh.pcap"), CONFIG)}
    timelines = {"replay": tool.timeline(recording("t6_slow.pcap"), CONFIG)}
    settings = tool.sweep({f: recording(f) for f in ("t6_slow.pcap", "t8_spoof.pcap")}, CONFIG,
                          min_ports=(31,), window_seconds=(211,))
    return tool.Report(CONFIG, runs, margins, timelines, settings)


def test_render_gives_the_same_text_twice_with_a_live_row_under_each_test():
    text = tool.render(small_report())
    assert text == tool.render(small_report())
    assert ("| T8 spoofed | replay | Flagged as spoofed; that machine is not blamed | probe 15, 62.1 ms | – | "
            "probe 4, 10.7 ms | 1 (3) | as expected |") in text
    assert ("| T2 SSH | replay | No scan alert | – (at most 1 port in 10 s) | – | – (score 0.25) | 0 "
            "| as expected |") in text
    # A live row under each test: T2, T6 and T8 in table 1, the scans T6 and T8 in tables 2 and 3
    assert text.count("|  | live |") == 3 + 2 + 2
    assert text.count("not run yet") == 1 + 7 + 2              # the method text, those rows, T6's two tables
    assert ("| With a longer window (replay) | from window_seconds 211 on: fired at probe 16 (15 ports), 225 s "
            "| – |") in text                               # probe 11 tried port 21 again
    assert "| 8 | 105.1 | 28 | closed | 1 | 256: scanner, final |" in text


def test_write_block_keeps_what_is_written_by_hand(tmp_path):
    path = tmp_path / "results.md"
    path.write_text(f"# Results\n\nby hand before\n\n{tool.START}\nold tables\n{tool.END}\n\nby hand after\n")
    tool.write_block(path, "new tables")
    once = path.read_text()
    assert once == f"# Results\n\nby hand before\n\n{tool.START}\n\nnew tables\n\n{tool.END}\n\nby hand after\n"
    tool.write_block(path, "new tables")
    assert path.read_text() == once


@pytest.mark.parametrize("text", ["no markers\n", f"{tool.START}\nonly the start\n",
                                  f"{tool.END}\n{tool.START}\n", f"{tool.START}\n{tool.START}\n{tool.END}\n"])
def test_write_block_refuses_without_its_two_markers(tmp_path, text):
    path = tmp_path / "results.md"
    path.write_text(text)
    with pytest.raises(SystemExit, match="nothing written"):
        tool.write_block(path, "new tables")
    assert path.read_text() == text


# --- main ---

def test_nothing_is_written_if_the_config_changed(monkeypatch):
    def measure_all(config):
        config["r1"]["min_ports"] = 1                  # as a bug that changed the loaded config would

    monkeypatch.setattr(tool, "measure_all", measure_all)
    monkeypatch.setattr(tool, "write_block", lambda path, block: pytest.fail("written"))
    with pytest.raises(SystemExit, match="nothing was written"):
        tool.main([])


def test_one_file_is_only_printed(monkeypatch, capsys):
    monkeypatch.setattr(tool, "write_block", lambda path, block: pytest.fail("written"))
    tool.main(["recordings/t8_spoof.pcap"])
    assert capsys.readouterr().out.startswith("T8 spoofed (replay): as expected\n  R1 probe 15, 62.1 ms; R2 –; ")


def test_a_file_that_is_no_test_is_refused():
    with pytest.raises(SystemExit, match="not one of the test files"):
        tool.main(["recordings/README.md"])
