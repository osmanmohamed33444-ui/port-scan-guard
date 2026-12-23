"""The operator's reset: clear what the detector holds in memory, and nothing else.

A reset does by hand what alerts.forget_seconds does after a silence, so the demo
does not need main.py restarted between parts. It must never touch the firewall,
the saved incidents or the mode: protection does not drop while it happens.
"""
import copy

import pytest

import db
import modes
from alerts import Detector
from lab import CONFIG, KALI_IP, KALI_MAC
from test_alerts import ARP_KALI, closed
from tests.test_responder import CONFIG as B_CONFIG, KALI, NOW, FakeFirewall

PORTS = [1, 2, 3, 4]          # four closed first tries: TRW reaches 256 and fires


def detector_with_a_scan(forget_seconds=CONFIG["alerts"]["forget_seconds"]):
    """A detector that has just seen one small scan from Kali."""
    config = copy.deepcopy(CONFIG)
    config["alerts"]["forget_seconds"] = forget_seconds
    published = []
    d = Detector(config, lambda: "watch", lambda ip: False, publish=published.append)
    for record in [ARP_KALI, *closed(PORTS)]:
        d.handle(record)
    return d, published


# --- Detector.forget_all ---

def test_it_forgets_the_card_everywhere_and_says_how_many():
    d, _ = detector_with_a_scan()
    assert d.forget_all() == 1
    assert not any(mac == KALI_MAC for _, mac in d.tracker.senders)
    assert not any(mac == KALI_MAC for _, mac in d.rules.r3.senders)
    assert d.alerts.cards == {}


def test_the_next_scan_is_judged_from_scratch():
    """The point of it: TRW decides again, so Fight back may block again."""
    d, published = detector_with_a_scan()
    first = published[-1].id
    d.forget_all()
    for record in closed([5, 6, 7, 8], start=1.0):
        d.handle(record)
    d.finish()
    assert published[-1].id != first, "the returning scan should get an incident of its own"
    assert "R3" in published[-1].rules and published[-1].confirmed


def test_the_last_update_is_published_before_the_card_goes():
    """A change still waiting for update_seconds must not be lost."""
    d, published = detector_with_a_scan()
    for record in closed([9], start=1.0):          # a fifth port: only grows counts
        d.handle(record)
    d.forget_all()
    assert published[-1].ports_tried == 5


def test_resetting_nothing_is_harmless():
    config = copy.deepcopy(CONFIG)
    d = Detector(config, lambda: "watch", lambda ip: False, publish=lambda i: None)
    assert d.forget_all() == 0


def test_the_facts_are_kept_so_the_attacker_is_still_named():
    """Which card owns which address describes the network, not the attack."""
    d, published = detector_with_a_scan()
    d.forget_all()
    for record in closed([5, 6, 7, 8], start=1.0):
        d.handle(record)
    d.finish()
    assert published[-1].attacker_ip == KALI_IP


# --- the request, as it travels from the dashboard ---

@pytest.fixture
def fw(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "PATH", tmp_path / "incidents.db")
    monkeypatch.setattr(modes, "_current", "watch")
    monkeypatch.setattr(modes, "_forget_all", None)
    fake = FakeFirewall(monkeypatch)
    modes.start(B_CONFIG, now=NOW)
    fake.calls.clear()
    return fake


def test_a_reset_request_reaches_the_detector_and_touches_no_firewall(fw):
    calls = []
    modes.use_detector(lambda: calls.append("forget") or 2)
    db.add_request("reset", "detector", when=NOW)
    modes.handle_requests(now=NOW + 1)
    (request,) = db.recent_requests()
    assert request["ok"] == 1 and "2 machine(s) forgotten" in request["result"]
    assert calls == ["forget"]
    assert fw.calls == [], "a reset must never change the firewall"


def test_a_reset_with_nothing_tracked_still_succeeds(fw):
    modes.use_detector(lambda: 0)
    db.add_request("reset", "detector", when=NOW)
    modes.handle_requests(now=NOW + 1)
    (request,) = db.recent_requests()
    assert request["ok"] == 1 and "nothing was being tracked" in request["result"]


def test_a_reset_without_a_detector_fails_with_a_reason(fw):
    """main.py connects the detector after the firewall starts, so this is reachable."""
    db.add_request("reset", "detector", when=NOW)
    modes.handle_requests(now=NOW + 1)
    (request,) = db.recent_requests()
    assert request["ok"] == 0 and "not running" in request["result"]


def test_a_reset_leaves_the_mode_and_its_blocks_alone(fw):
    modes.set_mode("fight", now=NOW)
    fw.calls.clear()
    modes.use_detector(lambda: 1)
    db.add_request("reset", "detector", when=NOW + 1)
    modes.handle_requests(now=NOW + 2)
    assert modes.current() == "fight" and db.current_mode() == "fight"
    assert fw.calls == []


def test_reset_is_a_known_request_kind():
    assert "reset" in db.REQUEST_KINDS
