"""B3: db.py on a temporary database file."""
import sqlite3

import pytest

import db
from models import Incident


@pytest.fixture(autouse=True)
def temporary_database(monkeypatch, tmp_path):
    monkeypatch.setattr(db, "PATH", tmp_path / "data" / "incidents.db")


def sample(**changes) -> Incident:
    values = dict(id="a" * 32, attacker_ip="192.168.56.20", attacker_mac="08:00:27:f6:ba:fa",
                  target_ip="192.168.56.10", first_seen=100.0, last_seen=108.0, rules=["R1"],
                  scan_type="UNKNOWN", ports_tried=46, sample_ports=[21, 22, 80], severity="high",
                  confirmed=True, explanation="R1: 46 different ports in 8 seconds")
    return Incident(**{**values, **changes})


def test_save_and_read_back_every_field():
    incident = sample(decoy_ips=["10.0.0.1", "10.0.0.2"], spoofed=True)
    db.save_incident(incident)
    assert db.incidents() == [incident]


def test_update_by_id_keeps_one_row():
    db.save_incident(sample())
    db.save_incident(sample(last_seen=120.0, ports_tried=900, rules=["R1", "R3"], scan_type="SYN"))
    (saved,) = db.incidents()
    assert saved.ports_tried == 900 and saved.rules == ["R1", "R3"] and saved.scan_type == "SYN"


def test_update_from_role_a_keeps_our_action():
    db.save_incident(sample())
    db.set_action("a" * 32, "blocked until 19:45")
    db.save_incident(sample(ports_tried=900))           # Role A always sends action None
    (saved,) = db.incidents()
    assert saved.action == "blocked until 19:45" and saved.ports_tried == 900


def test_confirmed_can_go_back_to_false():
    db.save_incident(sample())
    db.save_incident(sample(confirmed=False, attacker_ip="unknown"))
    (saved,) = db.incidents()
    assert saved.confirmed is False and saved.attacker_ip == "unknown"


def test_newest_activity_first():
    db.save_incident(sample(id="old", last_seen=50.0))
    db.save_incident(sample(id="new", last_seen=500.0))
    assert [i.id for i in db.incidents()] == ["new", "old"]


def test_everything_survives_a_restart(monkeypatch):
    """T19 in small: a new program reading the same file sees the old data."""
    db.save_incident(sample())
    db.add_block("192.168.56.20", "a" * 32, 100.0, 700.0)
    db.add_mode_change("fight", 90.0)
    db.set_status("detector", True, "capturing", 100.0)
    import importlib
    path = db.PATH
    importlib.reload(db)                                  # as if the program started again
    monkeypatch.setattr(db, "PATH", path)
    assert db.incidents() == [sample()]
    assert [b["ip"] for b in db.active_blocks(200.0)] == ["192.168.56.20"]
    assert db.current_mode() == "fight"
    assert db.status()["detector"]["message"] == "capturing"


def test_blocks_expire_and_can_be_removed():
    db.add_block("192.168.56.20", None, 100.0, 700.0)
    db.add_block("192.168.56.21", None, 100.0, 160.0)
    assert [b["ip"] for b in db.active_blocks(150.0)] == ["192.168.56.21", "192.168.56.20"]
    assert [b["ip"] for b in db.active_blocks(200.0)] == ["192.168.56.20"]
    db.remove_block("192.168.56.20", "unblocked by admin", 210.0)
    assert db.active_blocks(220.0) == []


def test_unblock_leaves_expired_blocks_of_the_same_address_alone():
    """Regression: an expired block ended on time; an unblock must not rewrite it."""
    db.add_block("192.168.56.20", None, 100.0, 160.0)     # expired at 160
    db.add_block("192.168.56.20", None, 200.0, 800.0)     # still running at 210
    db.remove_block("192.168.56.20", "unblocked by admin", 210.0)
    with sqlite3.connect(db.PATH) as connection:
        rows = connection.execute("SELECT started, removed, removed_reason FROM blocks ORDER BY id").fetchall()
    assert rows == [(100.0, None, None), (200.0, 210.0, "unblocked by admin")]


def test_mode_is_watch_until_the_first_change():
    assert db.current_mode() == "watch"
    db.add_mode_change("hide")
    db.add_mode_change("fight")
    assert db.current_mode() == "fight"


def test_status_is_updated_in_place():
    db.set_status("detector", True, "capturing", 100.0)
    db.set_status("detector", False, "Live capture needs root", 105.0)
    assert db.status() == {"detector": {"ok": False, "message": "Live capture needs root", "updated": 105.0}}


# --- B4: requests from the dashboard, and last_block ---

def test_requests_wait_until_main_finishes_them():
    first = db.add_request("mode", "hide", when=1.0)
    db.add_request("unblock", "192.168.56.20", when=2.0)
    assert [(r["kind"], r["value"]) for r in db.pending_requests()] == [
        ("mode", "hide"), ("unblock", "192.168.56.20")]                 # oldest first
    db.finish_request(first, True, "switched to hide", when=3.0)
    assert [r["kind"] for r in db.pending_requests()] == ["unblock"]
    newest, oldest = db.recent_requests()
    assert (oldest["done"], oldest["ok"], oldest["result"]) == (3.0, 1, "switched to hide")
    assert newest["done"] is None


def test_cancel_requests_ends_every_pending_one():
    db.add_request("mode", "fight", when=1.0)
    db.cancel_requests("not applied: main.py was not running", when=5.0)
    assert db.pending_requests() == []
    assert db.recent_requests()[0]["ok"] == 0


def test_unknown_request_kind_is_refused():
    with pytest.raises(ValueError):
        db.add_request("shell", "rm -rf /")


def test_last_block_is_the_newest_even_if_it_ended():
    assert db.last_block("a" * 32) is None
    db.add_block("192.168.56.20", "a" * 32, 100.0, 160.0)               # expired on time
    db.add_block("192.168.56.20", "a" * 32, 200.0, 800.0)
    db.remove_block("192.168.56.20", "unblocked by admin", 210.0)
    block = db.last_block("a" * 32)
    assert (block["started"], block["removed"], block["removed_reason"]) == (200.0, 210.0, "unblocked by admin")