"""B4: Role B's part of main.py (shared file: needs Mohamed's OK): defend(),
which runs for every live publish, and the detector's health reporting."""
import sqlite3

import pytest

import capture
import db
import firewall
import main
import modes
import responder
from tests.lab import CONFIG as LAB_CONFIG
from tests.test_db import sample
from tests.test_responder import CONFIG, KALI, FakeFirewall


@pytest.fixture
def fw(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "PATH", tmp_path / "incidents.db")
    monkeypatch.setattr(modes, "_current", "fight")
    responder.configure(CONFIG)
    return FakeFirewall(monkeypatch)


def test_defend_saves_then_blocks(fw):
    main.defend(sample())
    assert db.incidents()[0].action.startswith("blocked until ")
    assert fw.calls[0][:2] == ("block", KALI)


def test_failed_save_never_raises_and_never_blocks(fw, monkeypatch, capsys):
    """Regression: a database error in save_incident must not stop the detector,
    and must not leave a firewall block for an incident that was never saved."""
    def broken(incident):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(db, "save_incident", broken)
    main.defend(sample())                                   # must not raise into capture
    assert fw.calls == [] and db.active_blocks(0) == []
    assert "not saved and not acted on" in capsys.readouterr().out


def test_the_next_publish_saves_and_blocks(fw, monkeypatch):
    real_save = db.save_incident

    def broken(incident):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(db, "save_incident", broken)
    main.defend(sample())
    monkeypatch.setattr(db, "save_incident", real_save)
    main.defend(sample(ports_tried=900))                    # Role A's next update of the same incident
    assert fw.calls[0][:2] == ("block", KALI) and db.incidents()[0].ports_tried == 900


# --- the detector's health (System health on the dashboard) ---

LIVE_CONFIG = LAB_CONFIG                 # config.yaml, as main.py reads it


@pytest.fixture
def live_setup(monkeypatch, tmp_path):
    """A temporary database, and Role B's start with no firewall and no request thread."""
    monkeypatch.setattr(db, "PATH", tmp_path / "incidents.db")
    monkeypatch.setattr(modes, "start", lambda config: None)
    monkeypatch.setattr(modes, "serve_requests", lambda: None)


def detector_status():
    return db.status().get("detector")


def test_each_capture_report_is_a_heartbeat_then_it_says_it_stopped(live_setup, monkeypatch, capsys):
    seen = []

    def quiet_capture(handle_record, *args, report, **kwargs):   # no packets at all, then Ctrl+C
        seen.append(detector_status())                           # socket not open yet: nothing reported
        report("receive buffer: 33554432 bytes")
        seen.append(detector_status())
        report("tcp in 0, tcp out 0, arp 0, knocks 0 | decoded 0 | kernel: 0 packets, 0 dropped")
        seen.append(detector_status())

    monkeypatch.setattr(capture, "run_live", quiet_capture)
    main.live(LIVE_CONFIG)
    assert seen[0] is None
    assert seen[1]["ok"] is True and seen[1]["message"] == "capturing on enp0s8: receive buffer: 33554432 bytes"
    assert seen[2]["ok"] is True and "kernel: 0 packets, 0 dropped" in seen[2]["message"]
    assert detector_status()["ok"] is False
    assert detector_status()["message"] == "detector stopped (main.py ended)"
    assert "receive buffer" in capsys.readouterr().out                   # still printed, as before


def test_at_least_two_beats_fit_in_the_stale_window():
    """capture reports every SUMMARY_SECONDS; with fewer than two reports per
    dashboard.stale_seconds, one late summary would show "not running"."""
    assert 2 * capture.SUMMARY_SECONDS <= LIVE_CONFIG["dashboard"]["stale_seconds"]


def test_a_capture_that_never_reports_never_shows_ok(live_setup, monkeypatch):
    """E.g. a capture loop that hangs: no report, so no beat; B3's stale check then
    shows "detector not running" (tests/test_dashboard.py)."""
    seen = []
    monkeypatch.setattr(capture, "run_live", lambda *args, **kwargs: seen.append(detector_status()))
    main.live(LIVE_CONFIG)
    assert seen == [None]


def test_live_without_root_shows_the_reason(live_setup, monkeypatch):
    def no_root(*args, **kwargs):
        raise PermissionError
    monkeypatch.setattr(capture, "run_live", no_root)
    with pytest.raises(SystemExit, match="needs root"):
        main.live(LIVE_CONFIG)
    assert detector_status()["ok"] is False and "needs root" in detector_status()["message"]


def test_live_crash_shows_the_error_and_is_not_hidden(live_setup, monkeypatch):
    def crash(*args, report, **kwargs):
        report("receive buffer: 33554432 bytes")
        raise RuntimeError("socket closed")
    monkeypatch.setattr(capture, "run_live", crash)
    with pytest.raises(RuntimeError):
        main.live(LIVE_CONFIG)
    assert detector_status()["ok"] is False and "socket closed" in detector_status()["message"]


def test_detector_that_cant_be_built_shows_the_error(live_setup, monkeypatch):
    """Regression: the Detector is built inside the try, so its error reaches the dashboard."""
    def broken(*args, **kwargs):
        raise KeyError("local_network")
    monkeypatch.setattr(main.alerts, "Detector", broken)
    with pytest.raises(KeyError):
        main.live(LIVE_CONFIG)
    assert detector_status()["ok"] is False and "local_network" in detector_status()["message"]


def test_error_at_the_end_of_the_run_shows_in_the_status(live_setup, monkeypatch):
    def finish_fails(self):
        raise RuntimeError("publish failed")
    monkeypatch.setattr(capture, "run_live", lambda *args, **kwargs: None)
    monkeypatch.setattr(main.alerts.Detector, "finish", finish_fails)
    with pytest.raises(RuntimeError):
        main.live(LIVE_CONFIG)
    assert detector_status()["ok"] is False
    assert detector_status()["message"].startswith("detector stopped by an error at the end of the run")


def test_firewall_failure_at_start_says_the_detector_did_not_start(live_setup, monkeypatch):
    def no_root(config):
        raise firewall.FirewallError("Firewall changes need root")
    monkeypatch.setattr(modes, "start", no_root)
    with pytest.raises(SystemExit):
        main.start_defense(LIVE_CONFIG)
    assert detector_status()["ok"] is False
    assert detector_status()["message"] == "not started: Firewall changes need root"


def test_database_error_in_health_reporting_never_raises(monkeypatch, capsys):
    def broken(*args):
        raise sqlite3.OperationalError("database is locked")
    monkeypatch.setattr(db, "set_status", broken)
    main.report_detector(True, "capturing on enp0s8")
    assert "detector status not saved" in capsys.readouterr().out